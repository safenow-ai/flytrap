package feed

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math/big"
	"net/http"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/safenow-ai/flytrap/internal/rules"
)

// Keep is how many installed versions stay on disk (plus the active and pinned ones).
const Keep = 3

// Sources of the active bundle.
const (
	SourceFeed     = "feed"
	SourceEmbedded = "embedded"
)

// Manager installs, switches and reports on managed rule bundles in Dir ($FLYTRAP_HOME/rules).
type Manager struct {
	Dir      string              // $FLYTRAP_HOME/rules
	URL      string              // latest.json
	Keys     []ed25519.PublicKey // trusted signing keys
	Version  string              // running flytrap version, for min_flytrap
	Baseline []byte              // embedded bundle (may be nil)
	BaseSig  []byte              // its signature
	Client   *http.Client
	// AutoUpdate and Interval are reported in Status and used by Run.
	AutoUpdate bool
	Interval   time.Duration
	Now        func() time.Time
	Logf       func(format string, args ...any)

	mu       sync.Mutex
	baseOnce sync.Once
	base     *Bundle
	baseErr  error
}

// State is Dir/state.json.
type State struct {
	Pinned     string         `json:"pinned,omitempty"`
	Skipped    []string       `json:"skipped,omitempty"` // versions rolled back from: auto-update leaves them alone
	LastCheck  *time.Time     `json:"last_check,omitempty"`
	NextCheck  *time.Time     `json:"next_check,omitempty"`
	LastError  string         `json:"last_error,omitempty"`
	LatestSeen string         `json:"latest_seen,omitempty"`
	History    []HistoryEntry `json:"history,omitempty"` // newest first
}

// HistoryEntry is one change of the active version.
type HistoryEntry struct {
	Time    time.Time `json:"time"`
	Action  string    `json:"action"` // install | baseline | rollback | pin | unpin
	Version string    `json:"version"`
	From    string    `json:"from,omitempty"`
	Note    string    `json:"note,omitempty"`
}

// origin is Dir/<version>/origin.json.
type origin struct {
	Source      string    `json:"source"`
	URL         string    `json:"url,omitempty"`
	InstalledAt time.Time `json:"installed_at"`
	Changelog   string    `json:"changelog,omitempty"` // excerpt from latest.json
}

// InstalledVersion is one version on disk.
type InstalledVersion struct {
	Version     string     `json:"version"`
	ReleasedAt  *time.Time `json:"released_at,omitempty"`
	InstalledAt *time.Time `json:"installed_at,omitempty"`
	Source      string     `json:"source"`
	Current     bool       `json:"current"`
}

// Status is what `flytrap rules status` and the console show.
type Status struct {
	Version    string             `json:"version"`
	Source     string             `json:"source"` // feed | embedded
	ReleasedAt *time.Time         `json:"released_at,omitempty"`
	MinFlytrap string             `json:"min_flytrap,omitempty"`
	Signature  string             `json:"signature"` // "ok", or why not
	SHA256     string             `json:"sha256,omitempty"`
	Rules      int                `json:"rules"`
	Packs      int                `json:"packs"`
	Pinned     string             `json:"pinned,omitempty"`
	Skipped    []string           `json:"skipped,omitempty"`
	Installed  []string           `json:"installed"`
	Versions   []InstalledVersion `json:"versions"`
	Changelog  string             `json:"changelog,omitempty"`
	Baseline   string             `json:"baseline,omitempty"`
	AutoUpdate bool               `json:"auto_update"`
	Interval   string             `json:"interval,omitempty"`
	URL        string             `json:"url"`
	LastCheck  *time.Time         `json:"last_check,omitempty"`
	NextCheck  *time.Time         `json:"next_check,omitempty"`
	LastError  string             `json:"last_error,omitempty"`
	LatestSeen string             `json:"latest_seen,omitempty"`
	History    []HistoryEntry     `json:"history"`
}

// Result describes what an update, rollback or pin did.
type Result struct {
	Version  string `json:"version"`
	Previous string `json:"previous,omitempty"`
	Changed  bool   `json:"changed"`
	Message  string `json:"message"`
}

func (m *Manager) now() time.Time {
	if m.Now != nil {
		return m.Now().UTC()
	}
	return time.Now().UTC()
}

func (m *Manager) logf(format string, args ...any) {
	if m.Logf != nil {
		m.Logf(format, args...)
	}
}

func (m *Manager) client() *http.Client {
	if m.Client != nil {
		return m.Client
	}
	return &http.Client{Timeout: 60 * time.Second}
}

// ---- state and layout ----

func (m *Manager) statePath() string   { return filepath.Join(m.Dir, "state.json") }
func (m *Manager) currentPath() string { return filepath.Join(m.Dir, "current") }

func (m *Manager) loadState() State {
	var st State
	if b, err := os.ReadFile(m.statePath()); err == nil {
		_ = json.Unmarshal(b, &st)
	}
	return st
}

func (m *Manager) saveState(st State) error {
	if len(st.History) > 50 {
		st.History = st.History[:50]
	}
	b, err := json.MarshalIndent(st, "", "  ")
	if err != nil {
		return err
	}
	return writeAtomic(m.statePath(), append(b, '\n'))
}

func (st *State) record(e HistoryEntry) { st.History = append([]HistoryEntry{e}, st.History...) }

func (st *State) skipped(v string) bool {
	for _, s := range st.Skipped {
		if s == v {
			return true
		}
	}
	return false
}

func (st *State) unskip(v string) {
	out := st.Skipped[:0]
	for _, s := range st.Skipped {
		if s != v {
			out = append(out, s)
		}
	}
	st.Skipped = out
}

// writeAtomic writes a file through a temp file and a rename, so readers see the old or the new
// content, never half of it.
func writeAtomic(path string, data []byte) error {
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		return err
	}
	tmp, err := os.CreateTemp(filepath.Dir(path), ".tmp-"+filepath.Base(path)+"-*")
	if err != nil {
		return err
	}
	defer os.Remove(tmp.Name())
	if _, err := tmp.Write(data); err != nil {
		tmp.Close()
		return err
	}
	if err := tmp.Sync(); err != nil {
		tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	return os.Rename(tmp.Name(), path)
}

func (m *Manager) current() string {
	b, err := os.ReadFile(m.currentPath())
	if err != nil {
		return ""
	}
	v := strings.TrimSpace(string(b))
	if !ValidVersion(v) {
		return ""
	}
	return v
}

func (m *Manager) setCurrent(v string) error { return writeAtomic(m.currentPath(), []byte(v+"\n")) }

// installed lists version directories on disk, newest first.
func (m *Manager) installed() []string {
	ents, err := os.ReadDir(m.Dir)
	if err != nil {
		return nil
	}
	var out []string
	for _, e := range ents {
		if e.IsDir() && ValidVersion(e.Name()) {
			if _, err := os.Stat(filepath.Join(m.Dir, e.Name(), bundleFile)); err == nil {
				out = append(out, e.Name())
			}
		}
	}
	sort.Slice(out, func(i, j int) bool { return CompareVersions(out[i], out[j]) > 0 })
	return out
}

// loadInstalled reads and verifies an installed version.
func (m *Manager) loadInstalled(v string) (*Bundle, origin, error) {
	dir := filepath.Join(m.Dir, v)
	tb, err := os.ReadFile(filepath.Join(dir, bundleFile))
	if err != nil {
		return nil, origin{}, err
	}
	sig, err := os.ReadFile(filepath.Join(dir, sigFile))
	if err != nil {
		return nil, origin{}, err
	}
	b, err := m.verify(tb, sig, "", false)
	if err != nil {
		return nil, origin{}, fmt.Errorf("installed %s: %w", v, err)
	}
	if b.Manifest.Version != v {
		return nil, origin{}, fmt.Errorf("installed %s: manifest says %s", v, b.Manifest.Version)
	}
	var o origin
	if raw, err := os.ReadFile(filepath.Join(dir, "origin.json")); err == nil {
		_ = json.Unmarshal(raw, &o)
	}
	if o.Source == "" {
		o.Source = SourceFeed
	}
	return b, o, nil
}

// verify checks signature, sha256 (when wantSHA is set), manifest and min_flytrap and, with compile,
// that every rule parses and compiles: a bundle is installed whole or not at all.
func (m *Manager) verify(tarball, sig []byte, wantSHA string, compile bool) (*Bundle, error) {
	if len(m.Keys) == 0 {
		return nil, errors.New("no trusted feed keys")
	}
	sum, err := Verify(tarball, sig, m.Keys)
	if err != nil {
		return nil, err
	}
	if wantSHA != "" && !strings.EqualFold(sum, wantSHA) {
		return nil, fmt.Errorf("%w: got %s, latest.json says %s", ErrChecksum, sum, wantSHA)
	}
	b, err := ParseBundle(tarball)
	if err != nil {
		return nil, err
	}
	if !Satisfies(m.Version, b.Manifest.MinFlytrap) {
		return nil, fmt.Errorf("%w: %s needs flytrap %s or newer (this is %s)", ErrTooNew, b.Manifest.Version, b.Manifest.MinFlytrap, m.Version)
	}
	for p, data := range b.RuleFiles() {
		if !compile {
			break
		}
		rs, err := rules.ParseRules(data, p, rules.SourceManaged)
		if err != nil {
			return nil, fmt.Errorf("bundle %s: %w", b.Manifest.Version, err)
		}
		for _, r := range rs {
			if _, err := rules.Compile(r.Expression); err != nil {
				return nil, fmt.Errorf("bundle %s: %s: %s: %w", b.Manifest.Version, p, r.ID, err)
			}
		}
	}
	return b, nil
}

// baseline verifies the embedded bundle once.
func (m *Manager) baseline() (*Bundle, error) {
	m.baseOnce.Do(func() {
		if len(m.Baseline) == 0 {
			m.baseErr = errors.New("no embedded rules bundle")
			return
		}
		m.base, m.baseErr = m.verify(m.Baseline, m.BaseSig, "", true)
		if m.baseErr != nil {
			m.baseErr = fmt.Errorf("embedded bundle: %w", m.baseErr)
		}
	})
	return m.base, m.baseErr
}

// store writes a verified bundle into Dir/<version>/ (via a temp dir and a rename).
func (m *Manager) store(b *Bundle, tarball, sig []byte, o origin) error {
	v := b.Manifest.Version
	final := filepath.Join(m.Dir, v)
	if _, _, err := m.loadInstalled(v); err == nil {
		return nil // already there and valid
	}
	if err := os.MkdirAll(m.Dir, 0o700); err != nil {
		return err
	}
	tmp, err := os.MkdirTemp(m.Dir, ".install-"+v+"-*")
	if err != nil {
		return err
	}
	defer os.RemoveAll(tmp)
	mj, _ := json.MarshalIndent(b.Manifest, "", "  ")
	oj, _ := json.MarshalIndent(o, "", "  ")
	for name, data := range map[string][]byte{bundleFile: tarball, sigFile: sig, manifestName: append(mj, '\n'), "origin.json": append(oj, '\n')} {
		if err := os.WriteFile(filepath.Join(tmp, name), data, 0o600); err != nil {
			return err
		}
	}
	_ = os.RemoveAll(final) // an invalid leftover
	return os.Rename(tmp, final)
}

// prune keeps the Keep newest versions plus the active and pinned ones.
func (m *Manager) prune(keep ...string) {
	protect := map[string]bool{}
	for _, k := range keep {
		protect[k] = true
	}
	n := 0
	for _, v := range m.installed() {
		if protect[v] {
			n++
			continue
		}
		if n >= Keep {
			if err := os.RemoveAll(filepath.Join(m.Dir, v)); err == nil {
				m.logf("rules feed: removed old version %s", v)
			}
			continue
		}
		n++
	}
}

// ensureBaseline installs the embedded bundle when nothing installed is at least as new, unless the
// operator pinned a version or rolled back from the baseline version. It is a no-op when Dir is not
// writable (Active then falls back to the embedded bundle in memory).
func (m *Manager) ensureBaseline(st *State) {
	if len(m.Baseline) == 0 || st.Pinned != "" {
		return
	}
	b, err := m.baseline()
	if err != nil {
		m.logf("rules feed: %v", err)
		return
	}
	v := b.Manifest.Version
	if st.skipped(v) {
		return
	}
	cur := m.current()
	if cur != "" && CompareVersions(cur, v) >= 0 {
		if _, _, err := m.loadInstalled(cur); err == nil {
			return
		}
	}
	if err := m.store(b, m.Baseline, m.BaseSig, origin{Source: SourceEmbedded, InstalledAt: m.now()}); err != nil {
		return
	}
	if err := m.setCurrent(v); err != nil {
		return
	}
	st.record(HistoryEntry{Time: m.now(), Action: "baseline", Version: v, From: cur, Note: "embedded bundle"})
	_ = m.saveState(*st)
	m.prune(v)
}

// active resolves the bundle in use: the pinned version, else `current`, else the embedded bundle.
func (m *Manager) active() (*Bundle, string, error) {
	st := m.loadState()
	m.ensureBaseline(&st)
	want := st.Pinned
	if want == "" {
		want = m.current()
	}
	if want != "" {
		b, o, err := m.loadInstalled(want)
		if err == nil {
			return b, o.Source, nil
		}
		m.logf("rules feed: %v (using the embedded bundle)", err)
	}
	b, err := m.baseline()
	if err != nil {
		return nil, "", err
	}
	return b, SourceEmbedded, nil
}

// Active returns the bundle in use and where it came from (feed or embedded).
func (m *Manager) Active() (*Bundle, string, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.active()
}

// ManagedRules is the rules.Options.Managed source.
func (m *Manager) ManagedRules() (rules.ManagedSet, error) {
	b, _, err := m.Active()
	if err != nil {
		return rules.ManagedSet{}, err
	}
	return rules.ManagedSet{Version: b.Manifest.Version, Files: b.RuleFiles()}, nil
}

// Fingerprint changes whenever the active version may have changed on disk (for rules.Set.Watch).
func (m *Manager) Fingerprint() string {
	var b strings.Builder
	b.WriteString(m.current())
	for _, p := range []string{m.currentPath(), m.statePath()} {
		if fi, err := os.Stat(p); err == nil {
			fmt.Fprintf(&b, "|%d:%d", fi.Size(), fi.ModTime().UnixNano())
		}
	}
	return b.String()
}

// Status reports the active version, signature, schedule and history.
func (m *Manager) Status() Status {
	m.mu.Lock()
	defer m.mu.Unlock()
	st := m.loadState()
	s := Status{Pinned: st.Pinned, Skipped: st.Skipped, Installed: m.installed(), AutoUpdate: m.AutoUpdate, URL: m.URL,
		LastCheck: st.LastCheck, NextCheck: st.NextCheck, LastError: st.LastError, LatestSeen: st.LatestSeen, History: st.History}
	if s.Installed == nil {
		s.Installed = []string{}
	}
	if s.History == nil {
		s.History = []HistoryEntry{}
	}
	s.Versions = []InstalledVersion{}
	if m.Interval > 0 {
		s.Interval = ShortDuration(m.Interval)
	}
	if b, err := m.baseline(); err == nil {
		s.Baseline = b.Manifest.Version
	}
	b, src, err := m.active()
	if err != nil {
		s.Signature = err.Error()
		return s
	}
	for _, v := range s.Installed {
		iv := InstalledVersion{Version: v, Current: v == b.Manifest.Version}
		if ib, o, err := m.loadInstalled(v); err == nil {
			iv.Source = o.Source
			if !o.InstalledAt.IsZero() {
				t := o.InstalledAt
				iv.InstalledAt = &t
			}
			if !ib.Manifest.ReleasedAt.IsZero() {
				t := ib.Manifest.ReleasedAt
				iv.ReleasedAt = &t
			}
			if iv.Current {
				s.Changelog = o.Changelog
			}
		}
		s.Versions = append(s.Versions, iv)
	}
	s.Version, s.Source, s.Signature, s.SHA256 = b.Manifest.Version, src, "ok", b.SHA256
	s.MinFlytrap, s.Rules, s.Packs = b.Manifest.MinFlytrap, len(b.Manifest.Rules), len(b.Manifest.Packs)
	if !b.Manifest.ReleasedAt.IsZero() {
		t := b.Manifest.ReleasedAt
		s.ReleasedAt = &t
	}
	return s
}

// ---- network ----

func (m *Manager) fetch(ctx context.Context, url string, limit int64) ([]byte, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
	if err != nil {
		return nil, err
	}
	req.Header.Set("User-Agent", "flytrap/"+m.Version+" (rules feed)")
	resp, err := m.client().Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("GET %s: %s", url, resp.Status)
	}
	b, err := io.ReadAll(io.LimitReader(resp.Body, limit+1))
	if err != nil {
		return nil, err
	}
	if int64(len(b)) > limit {
		return nil, fmt.Errorf("GET %s: larger than %d bytes", url, limit)
	}
	return b, nil
}

// Check fetches latest.json.
func (m *Manager) Check(ctx context.Context) (*Latest, error) {
	if m.URL == "" {
		return nil, errors.New("no feed URL configured")
	}
	b, err := m.fetch(ctx, m.URL, maxLatestSize)
	if err != nil {
		return nil, err
	}
	var l Latest
	if err := json.Unmarshal(b, &l); err != nil {
		return nil, fmt.Errorf("latest.json: %w", err)
	}
	if !ValidVersion(l.Version) || l.URL == "" || l.SigURL == "" {
		return nil, fmt.Errorf("latest.json: incomplete (version %q)", l.Version)
	}
	return &l, nil
}

// download fetches, verifies and stores one release; allowDowngrade permits versions older than active.
func (m *Manager) download(ctx context.Context, version, url, sigURL, wantSHA, changelog, active string, allowDowngrade bool) (*Bundle, error) {
	tb, err := m.fetch(ctx, url, MaxBundleSize)
	if err != nil {
		return nil, err
	}
	sig, err := m.fetch(ctx, sigURL, maxSigSize)
	if err != nil {
		return nil, err
	}
	b, err := m.verify(tb, sig, wantSHA, true)
	if err != nil {
		return nil, err
	}
	if b.Manifest.Version != version {
		return nil, fmt.Errorf("bundle is version %s, expected %s", b.Manifest.Version, version)
	}
	if !allowDowngrade && active != "" && CompareVersions(b.Manifest.Version, active) < 0 {
		return nil, fmt.Errorf("%w: %s is older than the active %s", ErrDowngrade, b.Manifest.Version, active)
	}
	if err := m.store(b, tb, sig, origin{Source: SourceFeed, URL: url, InstalledAt: m.now(), Changelog: changelog}); err != nil {
		return nil, err
	}
	return b, nil
}

// UpdateOptions tune Update.
type UpdateOptions struct {
	// Manual is a `flytrap rules update` (or the console's button): it also installs a version that
	// was rolled back from, and reports a pin as an error instead of skipping quietly.
	Manual bool
}

// Update checks the feed and installs a newer release.
func (m *Manager) Update(ctx context.Context, o UpdateOptions) (Result, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	st := m.loadState()
	m.ensureBaseline(&st)
	activeB, _, _ := m.active()
	active := ""
	if activeB != nil {
		active = activeB.Manifest.Version
	}
	now := m.now()
	if st.Pinned != "" {
		if o.Manual {
			return Result{Version: active}, fmt.Errorf("pinned to %s: run `flytrap rules unpin` first", st.Pinned)
		}
		st.LastCheck = &now // nothing to do; keeps the schedule at one check per interval
		return Result{Version: active, Message: "pinned to " + st.Pinned}, m.saveState(st)
	}
	st.LastCheck = &now
	l, err := m.Check(ctx)
	if err != nil {
		st.LastError = err.Error()
		_ = m.saveState(st)
		return Result{Version: active}, err
	}
	st.LatestSeen = l.Version
	res := Result{Version: active, Previous: active}
	switch c := CompareVersions(l.Version, active); {
	case c == 0:
		st.LastError = ""
		res.Message = "up to date (" + active + ")"
		return res, m.saveState(st)
	case c < 0:
		err := fmt.Errorf("%w: the feed offers %s, older than the active %s", ErrDowngrade, l.Version, active)
		st.LastError = err.Error()
		_ = m.saveState(st)
		return res, err
	}
	if !o.Manual && st.skipped(l.Version) {
		st.LastError = ""
		res.Message = l.Version + " was rolled back from; waiting for a newer release"
		return res, m.saveState(st)
	}
	if !Satisfies(m.Version, l.MinFlytrap) {
		err := fmt.Errorf("%w: %s needs flytrap %s or newer (this is %s)", ErrTooNew, l.Version, l.MinFlytrap, m.Version)
		st.LastError = err.Error()
		_ = m.saveState(st)
		return res, err
	}
	b, err := m.download(ctx, l.Version, l.URL, l.SigURL, l.SHA256, l.Changelog, active, false)
	if err != nil {
		st.LastError = err.Error()
		_ = m.saveState(st)
		return res, err
	}
	if err := m.setCurrent(b.Manifest.Version); err != nil {
		return res, err
	}
	st.unskip(b.Manifest.Version)
	st.LastError = ""
	st.record(HistoryEntry{Time: now, Action: "install", Version: b.Manifest.Version, From: active})
	if err := m.saveState(st); err != nil {
		return res, err
	}
	m.prune(b.Manifest.Version)
	res.Version, res.Changed = b.Manifest.Version, true
	res.Message = fmt.Sprintf("installed %s (was %s)", b.Manifest.Version, active)
	return res, nil
}

// Rollback switches to the newest installed version older than the active one and marks the active
// one as skipped, so auto-update waits for a newer release instead of reinstalling it.
func (m *Manager) Rollback() (Result, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	st := m.loadState()
	if st.Pinned != "" {
		return Result{Version: st.Pinned}, fmt.Errorf("pinned to %s: run `flytrap rules unpin` first", st.Pinned)
	}
	m.ensureBaseline(&st)
	activeB, _, err := m.active()
	if err != nil {
		return Result{}, err
	}
	active := activeB.Manifest.Version
	target := ""
	for _, v := range m.installed() {
		if CompareVersions(v, active) < 0 {
			if _, _, err := m.loadInstalled(v); err == nil {
				target = v
				break
			}
		}
	}
	if target == "" {
		if b, err := m.baseline(); err == nil && CompareVersions(b.Manifest.Version, active) < 0 {
			if err := m.store(b, m.Baseline, m.BaseSig, origin{Source: SourceEmbedded, InstalledAt: m.now()}); err != nil {
				return Result{Version: active}, err
			}
			target = b.Manifest.Version
		}
	}
	if target == "" {
		return Result{Version: active}, fmt.Errorf("%w: no version older than %s is installed", ErrNoRollback, active)
	}
	if err := m.setCurrent(target); err != nil {
		return Result{Version: active}, err
	}
	if !st.skipped(active) {
		st.Skipped = append(st.Skipped, active)
	}
	st.record(HistoryEntry{Time: m.now(), Action: "rollback", Version: target, From: active})
	if err := m.saveState(st); err != nil {
		return Result{}, err
	}
	return Result{Version: target, Previous: active, Changed: true,
		Message: fmt.Sprintf("rolled back to %s; %s will not be reinstalled automatically", target, active)}, nil
}

// Pin switches to a version and holds it there (no auto-update) until Unpin. The version is taken
// from disk, the embedded bundle, or downloaded from the feed (same signature checks; downgrades
// allowed).
func (m *Manager) Pin(ctx context.Context, version string) (Result, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if !ValidVersion(version) {
		return Result{}, fmt.Errorf("%q is not a feed version (YYYY.MM.DD.N)", version)
	}
	st := m.loadState()
	m.ensureBaseline(&st)
	prev := ""
	if b, _, err := m.active(); err == nil {
		prev = b.Manifest.Version
	}
	if _, _, err := m.loadInstalled(version); err != nil {
		if b, berr := m.baseline(); berr == nil && b.Manifest.Version == version {
			if err := m.store(b, m.Baseline, m.BaseSig, origin{Source: SourceEmbedded, InstalledAt: m.now()}); err != nil {
				return Result{Version: prev}, err
			}
		} else {
			l, err := m.Check(ctx)
			if err != nil {
				return Result{Version: prev}, fmt.Errorf("%s is not installed and the feed is unreachable: %w", version, err)
			}
			url, sigURL, sha, notes := strings.ReplaceAll(l.URL, l.Version, version), strings.ReplaceAll(l.SigURL, l.Version, version), "", ""
			if l.Version == version {
				sha, notes = l.SHA256, l.Changelog
			}
			if _, err := m.download(ctx, version, url, sigURL, sha, notes, prev, true); err != nil {
				return Result{Version: prev}, err
			}
		}
	}
	if err := m.setCurrent(version); err != nil {
		return Result{Version: prev}, err
	}
	st.Pinned = version
	st.record(HistoryEntry{Time: m.now(), Action: "pin", Version: version, From: prev})
	if err := m.saveState(st); err != nil {
		return Result{}, err
	}
	m.prune(version)
	return Result{Version: version, Previous: prev, Changed: version != prev, Message: "pinned to " + version}, nil
}

// Unpin releases a pin; the next check moves forward again.
func (m *Manager) Unpin() (Result, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	st := m.loadState()
	if st.Pinned == "" {
		return Result{Version: m.current(), Message: "not pinned"}, nil
	}
	v := st.Pinned
	st.Pinned = ""
	st.record(HistoryEntry{Time: m.now(), Action: "unpin", Version: v})
	if err := m.saveState(st); err != nil {
		return Result{}, err
	}
	return Result{Version: v, Message: "unpinned " + v + "; the next update check moves forward"}, nil
}

// ---- schedule ----

func randDuration(max time.Duration) time.Duration {
	if max <= 0 {
		return 0
	}
	n, err := rand.Int(rand.Reader, big.NewInt(int64(max)))
	if err != nil {
		return max / 2
	}
	return time.Duration(n.Int64())
}

// nextCheck is LastCheck + Interval ± Interval/12 (two hours either way for a day). A check that is
// overdue (first run, or the server was down) happens within a few minutes (at most half an
// interval), spread so that many installs restarting together do not hit the feed at once. After a
// failed check the next one comes after an eighth of the interval.
func (m *Manager) nextCheck(st State, now time.Time, failed bool) time.Time {
	iv := m.Interval
	if iv <= 0 {
		iv = 24 * time.Hour
	}
	if failed {
		iv = max(iv/8, time.Second)
	}
	soon := func(base, spread time.Duration) time.Time {
		return now.Add(min(base+randDuration(spread), iv/2))
	}
	if st.LastCheck == nil {
		return soon(time.Minute, 9*time.Minute)
	}
	j := iv / 12
	next := st.LastCheck.Add(iv - j + randDuration(2*j))
	if next.Before(now) {
		next = soon(time.Minute, 4*time.Minute)
	}
	return next
}

// Run checks the feed on schedule until ctx ends, calling onChange after a new version is installed.
func (m *Manager) Run(ctx context.Context, onChange func()) {
	failed := false
	for {
		st := m.loadState()
		next := m.nextCheck(st, m.now(), failed)
		st.NextCheck = &next
		m.mu.Lock()
		_ = m.saveState(st)
		m.mu.Unlock()
		t := time.NewTimer(time.Until(next))
		select {
		case <-ctx.Done():
			t.Stop()
			return
		case <-t.C:
		}
		cctx, cancel := context.WithTimeout(ctx, 5*time.Minute)
		res, err := m.Update(cctx, UpdateOptions{})
		cancel()
		failed = err != nil
		switch {
		case err != nil:
			m.logf("rules feed: update failed: %v", err)
		case res.Changed:
			m.logf("rules feed: %s", res.Message)
			if onChange != nil {
				onChange()
			}
		}
	}
}

// ShortDuration prints 24h rather than 24h0m0s.
func ShortDuration(d time.Duration) string {
	out := d.String()
	if strings.HasSuffix(out, "m0s") {
		out = strings.TrimSuffix(out, "0s")
	}
	if strings.HasSuffix(out, "h0m") {
		out = strings.TrimSuffix(out, "0m")
	}
	return out
}
