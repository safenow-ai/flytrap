package plant

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"time"

	"github.com/safenow-ai/flytrap/internal/decoys"
	"github.com/safenow-ai/flytrap/internal/model"
)

// Result summarises a plant run.
type Result struct {
	Rendered []Rendered
	Skips    []Skip
	Applied  bool
}

// QuietLease is how long file-open reports are ignored for decoy files plant or remove is about to
// touch. It is renewed before every step that touches files.
const QuietLease = 2 * time.Minute

func filePath(d *model.Decoy) string { return filepath.Join(d.Root, d.File) }

// Quiet tells the server that this process is about to read or rewrite the decoy files under root on
// host (planting reads existing files to append to them and scans .env files for naming), so a
// running flytrap watch reporting those opens does not raise an alert.
func Quiet(srv Server, host, root string) error {
	if root == "" {
		return nil
	}
	all, err := srv.Manifest()
	if err != nil {
		return err
	}
	var ids []string
	for _, d := range all {
		if d.Status == model.StatusActive && d.Host == host && d.Watchable() && under(filePath(d), root) {
			ids = append(ids, d.ID)
		}
	}
	return srv.Quiet(ids, QuietLease)
}

// quietFiles quiets every active decoy on host that lives in the same file as one of ds: removing one
// decoy rewrites the whole file, which opens it.
func quietFiles(srv Server, all []*model.Decoy, ds []*model.Decoy, host string) error {
	files := map[string]bool{}
	for _, d := range ds {
		if d.File != "" && d.Root != "" {
			files[filePath(d)] = true
		}
	}
	var ids []string
	for _, d := range all {
		if d.Status == model.StatusActive && d.Host == host && d.File != "" && files[filePath(d)] {
			ids = append(ids, d.ID)
		}
	}
	return srv.Quiet(ids, QuietLease)
}

// Prepare plans and renders. With apply=false the materials are previews: nothing is reserved on the
// server and nothing is written.
func Prepare(srv Server, o Options, apply bool) (*Result, error) {
	if o.Profile != "ci" {
		if err := Quiet(srv, o.Host, o.Root); err != nil {
			return nil, err
		}
	}
	items, skips := Plan(o)
	res := &Result{Skips: skips}
	if len(items) == 0 {
		return res, nil
	}
	mats, err := srv.Materials(decoys.Request{Items: MaterialItems(items, o), Preview: !apply, BaseURL: o.BaseURL, PGHost: o.PGHost, PGPort: o.PGPort})
	if err != nil {
		return nil, err
	}
	var keepItems []Item
	var keepMats []decoys.Materials
	for i, m := range mats {
		if m.AWS.Unavailable {
			res.Skips = append(res.Skips, Skip{items[i].Pack.ID, "no AWS canary keys registered (run `flytrap aws init`)"})
			continue
		}
		keepItems = append(keepItems, items[i])
		keepMats = append(keepMats, m)
	}
	res.Rendered, err = Render(keepItems, keepMats, o)
	return res, err
}

// Apply records the decoys in the manifest, then writes them. If a write fails, everything written
// in this run is rolled back.
func Apply(srv Server, o Options, res *Result) error {
	if len(res.Rendered) == 0 {
		return nil
	}
	ds := make([]*model.Decoy, len(res.Rendered))
	for i, r := range res.Rendered {
		ds[i] = r.Decoy(o)
	}
	if o.Profile != "ci" {
		// Confirmation can take a while: renew the lease right before the files are written.
		if err := Quiet(srv, o.Host, o.Root); err != nil {
			return err
		}
	}
	if err := srv.Activate(ds); err != nil {
		return fmt.Errorf("record decoys on the trap server: %w", err)
	}
	var done []*model.Decoy
	for i, r := range res.Rendered {
		if err := writeOne(o.Root, r); err != nil {
			for j := len(done) - 1; j >= 0; j-- {
				_, _ = removeOne(done[j], true)
			}
			for _, d := range ds {
				_ = srv.MarkRemoved(d.ID)
			}
			return fmt.Errorf("%s: %w (rolled back)", r.Pack.ID, err)
		}
		done = append(done, ds[i])
	}
	res.Applied = true
	return nil
}

func writeOne(root string, r Rendered) error {
	if r.Mode == "ci" {
		return nil
	}
	path := filepath.Join(root, r.File)
	switch r.Mode {
	case "append":
		if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
			return err
		}
		f, err := os.OpenFile(path, os.O_WRONLY|os.O_APPEND|os.O_CREATE, 0o600)
		if err != nil {
			return err
		}
		if _, err := f.WriteString(r.Inserted); err != nil {
			f.Close()
			return err
		}
		err = f.Close()
		if strings.HasSuffix(path, ".pgpass") {
			_ = os.Chmod(path, 0o600)
		}
		return err
	case "create":
		if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
			return err
		}
		f, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o644)
		if err != nil {
			return err
		}
		if _, err := f.WriteString(r.Inserted); err != nil {
			f.Close()
			return err
		}
		return f.Close()
	}
	return fmt.Errorf("unknown mode %q", r.Mode)
}

// RemoveOutcome reports what happened to one decoy.
type RemoveOutcome struct {
	Decoy  *model.Decoy
	Status string // removed | skipped | manual
	Note   string
}

// errChanged means the planted content was edited since planting; we don't guess.
var errChanged = errors.New("content changed since planting; remove it by hand or use --force")

func removeOne(d *model.Decoy, force bool) (string, error) {
	path := filepath.Join(d.Root, d.File)
	switch d.Mode {
	case "ci":
		return "Delete the CI variables at " + d.Location + " by hand.", nil
	case "chain":
		return "", nil
	case "create":
		b, err := os.ReadFile(path)
		if errors.Is(err, os.ErrNotExist) {
			return "file already gone", cleanupDirs(d)
		}
		if err != nil {
			return "", err
		}
		if string(b) != d.Inserted && !force {
			return "", errChanged
		}
		if err := os.Remove(path); err != nil {
			return "", err
		}
		return "", cleanupDirs(d)
	case "append":
		b, err := os.ReadFile(path)
		if errors.Is(err, os.ErrNotExist) {
			return "file already gone", nil
		}
		if err != nil {
			return "", err
		}
		s := string(b)
		i := strings.LastIndex(s, d.Inserted)
		if i < 0 {
			// The separator may have been edited; fall back to the block itself.
			trimmed := strings.TrimLeft(d.Inserted, "\n")
			if i = strings.LastIndex(s, trimmed); i < 0 {
				return "", errChanged
			}
			s = s[:i] + s[i+len(trimmed):]
		} else {
			s = s[:i] + s[i+len(d.Inserted):]
		}
		// Planting created this file (a create_missing pack): once the last decoy in it is gone, the
		// file goes too, so the target looks exactly as it did before.
		if d.Meta["created_file"] == "true" && strings.TrimSpace(s) == "" {
			if err := os.Remove(path); err != nil {
				return "", err
			}
			return "", cleanupDirs(d)
		}
		st, err := os.Stat(path)
		if err != nil {
			return "", err
		}
		return "", os.WriteFile(path, []byte(s), st.Mode().Perm())
	}
	return "", fmt.Errorf("unknown mode %q", d.Mode)
}

func cleanupDirs(d *model.Decoy) error {
	for i := len(d.CreatedDirs) - 1; i >= 0; i-- {
		p := filepath.Join(d.Root, d.CreatedDirs[i])
		entries, err := os.ReadDir(p)
		if err != nil || len(entries) > 0 {
			continue
		}
		if err := os.Remove(p); err != nil {
			return err
		}
	}
	return nil
}

// RemoveOptions selects decoys to remove.
type RemoveOptions struct {
	Root  string   // remove decoys planted under this path ("" with All)
	All   bool     // every decoy planted on this host
	IDs   []string // specific decoys
	Host  string
	Force bool
}

func under(root, path string) bool {
	if root == "" {
		return false
	}
	rel, err := filepath.Rel(path, root)
	return err == nil && rel != ".." && !strings.HasPrefix(rel, "../")
}

// Remove deletes decoys listed in the manifest, newest first, and marks them removed on the server.
func Remove(srv Server, o RemoveOptions) ([]RemoveOutcome, error) {
	all, err := srv.Manifest()
	if err != nil {
		return nil, err
	}
	ids := map[string]bool{}
	for _, id := range o.IDs {
		ids[id] = true
	}
	match := func(d *model.Decoy) bool {
		if d.Status != model.StatusActive || d.Mode == "chain" {
			return false
		}
		return ids[d.ID] || (o.All && (d.Host == o.Host || d.Mode == "ci")) || (o.Root != "" && d.Host == o.Host && under(d.Root, o.Root))
	}
	// Quiet first: removal reads every decoy file and rewrites shared ones, and a running
	// flytrap watch must not report that as an intruder. Removed decoys are ignored by the server
	// afterwards anyway.
	var selected []*model.Decoy
	for _, d := range all {
		if match(d) && d.Host == o.Host {
			selected = append(selected, d)
		}
	}
	if err := quietFiles(srv, all, selected, o.Host); err != nil {
		return nil, err
	}
	var out []RemoveOutcome
	for _, d := range all { // newest first, so stacked appends come off in reverse order
		if !match(d) {
			continue
		}
		if d.Host != o.Host && d.Mode != "ci" {
			out = append(out, RemoveOutcome{d, "skipped", "planted on " + d.Host + ": run flytrap remove there"})
			continue
		}
		note, err := removeOne(d, o.Force)
		if err != nil {
			out = append(out, RemoveOutcome{d, "skipped", err.Error()})
			continue
		}
		if err := srv.MarkRemoved(d.ID); err != nil {
			return out, err
		}
		st := "removed"
		if d.Mode == "ci" {
			st = "manual"
		}
		out = append(out, RemoveOutcome{d, st, note})
	}
	return out, nil
}

// ActiveRepo reports whether root is a git repo with a commit in the last 14 days. Your own AI
// coding agents read such repos greedily, so agent bait is off there by default.
func ActiveRepo(root string) bool {
	out, err := exec.Command("git", "-C", root, "log", "-1", "--format=%ct").Output()
	if err != nil {
		return false
	}
	sec, err := strconv.ParseInt(strings.TrimSpace(string(out)), 10, 64)
	if err != nil {
		return false
	}
	return time.Since(time.Unix(sec, 0)) < 14*24*time.Hour
}

var ghRemote = regexp.MustCompile(`github\.com[:/]([^/]+)/([^/\s]+?)(?:\.git)?$`)

// RemoteVisibility checks whether the repo's origin is a public GitHub repo. known=false when there
// is no remote, it isn't GitHub, or the check failed.
func RemoteVisibility(root string) (remote string, public, known bool) {
	out, err := exec.Command("git", "-C", root, "remote", "get-url", "origin").Output()
	if err != nil {
		return "", false, false
	}
	remote = strings.TrimSpace(string(out))
	m := ghRemote.FindStringSubmatch(remote)
	if m == nil {
		return remote, false, false
	}
	ctx, cancel := context.WithTimeout(context.Background(), 4*time.Second)
	defer cancel()
	req, _ := http.NewRequestWithContext(ctx, http.MethodGet, "https://api.github.com/repos/"+m[1]+"/"+m[2], nil)
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		return remote, false, false
	}
	defer resp.Body.Close()
	if resp.StatusCode == http.StatusNotFound {
		return remote, false, true // private (or gone): not visible anonymously
	}
	var r struct {
		Private bool `json:"private"`
	}
	if resp.StatusCode != http.StatusOK || json.NewDecoder(resp.Body).Decode(&r) != nil {
		return remote, false, false
	}
	return remote, !r.Private, true
}
