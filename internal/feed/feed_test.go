package feed

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/safenow-ai/flytrap/internal/config"
	"github.com/safenow-ai/flytrap/internal/rules"
	rulesbundle "github.com/safenow-ai/flytrap/rules"
)

// Every test here uses a throwaway key pair; the real feed key never appears in tests.

func newKey(t *testing.T) (ed25519.PublicKey, ed25519.PrivateKey) {
	t.Helper()
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	return pub, priv
}

func ruleFile(id, expr string) string {
	return fmt.Sprintf("id: %s\nversion: 1\nname: rule %s\nseverity: medium\nexpression: %q\naction: misdirect\nmode: log\nevidence: [scanner]\nscore: 1\n", id, id, expr)
}

// bundle builds a release with one rule named after the version, so tests can tell versions apart.
func bundle(t *testing.T, version, minFlytrap string, extra map[string][]byte) []byte {
	t.Helper()
	files := map[string][]byte{
		"rules/FT-0001.yaml":        []byte(ruleFile("FT-0001", `request.path == "/`+version+`"`)),
		"packs/virtual-decoys.yaml": []byte("id: virtual-decoys\nroutes: []\n"),
	}
	for k, v := range extra {
		files[k] = v
	}
	tb, _, err := BuildBundle(Manifest{Version: version, MinFlytrap: minFlytrap, ReleasedAt: time.Date(2026, 1, 2, 3, 4, 5, 0, time.UTC)}, files)
	if err != nil {
		t.Fatal(err)
	}
	return tb
}

// feedServer serves latest.json and releases; tests change what it serves as they go.
type feedServer struct {
	*httptest.Server
	mu     sync.Mutex
	files  map[string][]byte
	latest Latest
	hits   int
}

func newFeedServer(t *testing.T) *feedServer {
	f := &feedServer{files: map[string][]byte{}}
	f.Server = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		f.mu.Lock()
		defer f.mu.Unlock()
		f.hits++
		if r.URL.Path == "/latest.json" {
			_ = json.NewEncoder(w).Encode(f.latest)
			return
		}
		b, ok := f.files[r.URL.Path]
		if !ok {
			http.NotFound(w, r)
			return
		}
		w.Write(b)
	}))
	t.Cleanup(f.Close)
	return f
}

// publish adds a release; with latest it also becomes latest.json.
func (f *feedServer) publish(version string, tarball, sig []byte, latest bool) {
	f.mu.Lock()
	defer f.mu.Unlock()
	base := "/releases/" + version + "/bundle-" + version + ".tar.gz"
	f.files[base] = tarball
	f.files[base+".sig"] = sig
	if latest {
		b, err := ParseBundle(tarball)
		sha := ""
		if err == nil {
			sha = b.SHA256
		}
		f.latest = Latest{Version: version, URL: f.URL + base, SigURL: f.URL + base + ".sig", SHA256: sha, ReleasedAt: time.Now().UTC()}
	}
}

func (f *feedServer) setLatest(fn func(*Latest)) {
	f.mu.Lock()
	defer f.mu.Unlock()
	fn(&f.latest)
}

func newManager(t *testing.T, url string, pub ed25519.PublicKey, priv ed25519.PrivateKey, baseVersion string) *Manager {
	t.Helper()
	m := &Manager{Dir: filepath.Join(t.TempDir(), "rules"), URL: url, Keys: []ed25519.PublicKey{pub}, Version: "0.3.0",
		AutoUpdate: true, Interval: 24 * time.Hour, Client: &http.Client{Timeout: 5 * time.Second}}
	if baseVersion != "" {
		m.Baseline = bundle(t, baseVersion, "0.3.0", nil)
		m.BaseSig = Sign(m.Baseline, priv)
	}
	return m
}

func active(t *testing.T, m *Manager) (string, string) {
	t.Helper()
	b, src, err := m.Active()
	if err != nil {
		t.Fatalf("Active: %v", err)
	}
	return b.Manifest.Version, src
}

func TestEmbeddedBaselineIsTheManagedRuleset(t *testing.T) {
	keys, err := TrustedKeys(nil)
	if err != nil {
		t.Fatal(err)
	}
	m := &Manager{Keys: keys, Version: "0.3.0", Baseline: rulesbundle.Bundle, BaseSig: rulesbundle.Signature}
	b, err := m.baseline()
	if err != nil {
		t.Fatalf("the embedded bundle must verify against the built-in key: %v", err)
	}
	if !Satisfies("0.3.0", b.Manifest.MinFlytrap) {
		t.Fatalf("embedded bundle needs flytrap %s", b.Manifest.MinFlytrap)
	}
	var all []*rules.Rule
	for p, data := range b.RuleFiles() {
		rs, err := rules.ParseRules(data, p, rules.SourceManaged)
		if err != nil {
			t.Fatal(err)
		}
		all = append(all, rs...)
	}
	if n := len(all); n < 25 || n > 40 {
		t.Fatalf("managed ruleset has %d rules, want 25-40", n)
	}
	for _, r := range all {
		res, err := rules.RunExamples(r)
		if err != nil {
			t.Errorf("%s: %v", r.ID, err)
			continue
		}
		pos, neg := 0, 0
		for _, x := range res {
			if !x.OK() {
				t.Errorf("%s %q: want match=%v, got %v %s", r.ID, x.Name, x.Want, x.Got, x.Err)
			}
			if x.Want {
				pos++
			} else {
				neg++
			}
		}
		if pos == 0 || neg == 0 {
			t.Errorf("%s needs a positive and a benign example (has %d and %d)", r.ID, pos, neg)
		}
		// The baseline enforces only high-confidence rules (decoys, secret/credential/backup probes,
		// injection probes); rules on user agents or on paths a real app may serve only log.
		if want := baselineEnforced[r.ID]; (r.Mode == rules.ModeEnforce) != want {
			t.Errorf("%s: mode %s, want enforce=%v in the baseline", r.ID, r.Mode, want)
		}
		if r.Action == "block" {
			t.Errorf("%s: managed rules never default to block", r.ID)
		}
	}
	// The other key must not verify it.
	other, _ := newKey(t)
	if _, err := Verify(rulesbundle.Bundle, rulesbundle.Signature, []ed25519.PublicKey{other}); !errors.Is(err, ErrSignature) {
		t.Fatalf("wrong key: %v", err)
	}
}

// baselineEnforced is the set of managed rules the feed's first release enforces.
var baselineEnforced = map[string]bool{
	"FT-1007": true, "FT-1103": true, "FT-1104": true, "FT-1105": true, "FT-1107": true,
	"FT-1201": true, "FT-1202": true, "FT-1203": true, "FT-1204": true, "FT-1205": true,
	"FT-1303": true, "FT-1305": true, "FT-1405": true, "FT-1406": true, "FT-1407": true,
	"FT-1408": true, "FT-1409": true,
}

func TestOfflineFallback(t *testing.T) {
	pub, priv := newKey(t)
	dead := httptest.NewServer(http.NotFoundHandler())
	url := dead.URL + "/latest.json"
	dead.Close() // nothing listens there now
	m := newManager(t, url, pub, priv, "2026.01.01.1")

	if v, src := active(t, m); v != "2026.01.01.1" || src != SourceEmbedded {
		t.Fatalf("fresh install: %s %s", v, src)
	}
	if _, err := m.Update(context.Background(), UpdateOptions{}); err == nil {
		t.Fatal("update without network should fail")
	}
	st := m.Status()
	if st.Version != "2026.01.01.1" || st.Signature != "ok" || st.LastError == "" || st.LastCheck == nil {
		t.Fatalf("status after a failed check: %+v", st)
	}
	// The engine works from the embedded bundle.
	cfg := config.Default()
	cfg.Home = t.TempDir()
	eng, err := Engine(cfg, m, nil)
	if err != nil || eng.Rule("FT-0001") == nil || eng.Version() != "2026.01.01.1" {
		t.Fatalf("engine offline: %v", err)
	}
	// Read-only data directory: the embedded bundle is used straight from memory.
	ro := newManager(t, url, pub, priv, "2026.01.01.1")
	ro.Dir = filepath.Join(t.TempDir(), "file")
	os.WriteFile(ro.Dir, []byte("not a directory"), 0o600)
	if v, src := active(t, ro); v != "2026.01.01.1" || src != SourceEmbedded {
		t.Fatalf("unwritable dir: %s %s", v, src)
	}
}

func TestUpdateInstallsVerifiedRelease(t *testing.T) {
	pub, priv := newKey(t)
	f := newFeedServer(t)
	m := newManager(t, f.URL+"/latest.json", pub, priv, "2026.01.01.1")
	tb := bundle(t, "2026.02.01.1", "0.3.0", nil)
	f.publish("2026.02.01.1", tb, Sign(tb, priv), true)
	f.setLatest(func(l *Latest) { l.Changelog = "new rules" })

	res, err := m.Update(context.Background(), UpdateOptions{})
	if err != nil || !res.Changed || res.Version != "2026.02.01.1" || res.Previous != "2026.01.01.1" {
		t.Fatalf("update: %+v %v", res, err)
	}
	if v, src := active(t, m); v != "2026.02.01.1" || src != SourceFeed {
		t.Fatalf("active: %s %s", v, src)
	}
	for _, f := range []string{"current", "state.json", "2026.02.01.1/bundle.tar.gz", "2026.02.01.1/bundle.tar.gz.sig", "2026.02.01.1/manifest.json"} {
		if _, err := os.Stat(filepath.Join(m.Dir, f)); err != nil {
			t.Errorf("missing %s", f)
		}
	}
	st := m.Status()
	if st.Changelog != "new rules" || len(st.Versions) != 2 || !st.Versions[0].Current || st.History[0].Action != "install" {
		t.Fatalf("status: %+v", st)
	}
	// Up to date now.
	if res, err := m.Update(context.Background(), UpdateOptions{}); err != nil || res.Changed {
		t.Fatalf("second update: %+v %v", res, err)
	}
	// The engine follows the active version.
	ms, err := m.ManagedRules()
	if err != nil || ms.Version != "2026.02.01.1" || !strings.Contains(string(ms.Files["rules/FT-0001.yaml"]), "2026.02.01.1") {
		t.Fatalf("managed rules: %v %v", ms.Version, err)
	}
}

func TestTamperedBundleRejected(t *testing.T) {
	pub, priv := newKey(t)
	f := newFeedServer(t)
	m := newManager(t, f.URL+"/latest.json", pub, priv, "2026.01.01.1")
	good := bundle(t, "2026.02.01.1", "0.3.0", nil)
	sig := Sign(good, priv)

	// A byte flipped in transit (or on the mirror): the signature no longer verifies.
	bad := append([]byte(nil), good...)
	bad[len(bad)/2] ^= 0xff
	f.publish("2026.02.01.1", bad, sig, true)
	f.setLatest(func(l *Latest) { l.SHA256 = "" })
	if _, err := m.Update(context.Background(), UpdateOptions{Manual: true}); !errors.Is(err, ErrSignature) {
		t.Fatalf("tampered tarball: %v", err)
	}
	// latest.json lies about the sha256 of a correctly signed bundle.
	f.publish("2026.02.01.1", good, sig, true)
	f.setLatest(func(l *Latest) { l.SHA256 = strings.Repeat("0", 64) })
	if _, err := m.Update(context.Background(), UpdateOptions{Manual: true}); !errors.Is(err, ErrChecksum) {
		t.Fatalf("sha256 mismatch: %v", err)
	}
	// A signed tarball whose manifest does not match its files (built and signed wrong).
	tb, _, _ := BuildBundle(Manifest{Version: "2026.02.01.1", MinFlytrap: "0.3.0"}, map[string][]byte{"rules/FT-0001.yaml": []byte(ruleFile("FT-0001", "true"))})
	tb = rewriteEntry(t, tb, "rules/FT-0001.yaml", []byte(ruleFile("FT-0001", "false")))
	f.publish("2026.02.01.1", tb, Sign(tb, priv), true)
	if _, err := m.Update(context.Background(), UpdateOptions{Manual: true}); !errors.Is(err, ErrChecksum) {
		t.Fatalf("file not matching its manifest: %v", err)
	}
	if v, _ := active(t, m); v != "2026.01.01.1" {
		t.Fatalf("a rejected bundle must change nothing, active is %s", v)
	}
	if st := m.Status(); st.LastError == "" || len(st.Installed) != 1 {
		t.Fatalf("status: %+v", st)
	}
}

// rewriteEntry replaces one file's content inside a tarball without touching the manifest.
func rewriteEntry(t *testing.T, tarball []byte, name string, data []byte) []byte {
	t.Helper()
	zr, err := gzip.NewReader(bytes.NewReader(tarball))
	if err != nil {
		t.Fatal(err)
	}
	tr := tar.NewReader(zr)
	var buf bytes.Buffer
	zw := gzip.NewWriter(&buf)
	tw := tar.NewWriter(zw)
	for {
		h, err := tr.Next()
		if err != nil {
			break
		}
		body := new(bytes.Buffer)
		body.ReadFrom(tr)
		b := body.Bytes()
		if h.Name == name {
			b = data
		}
		h.Size = int64(len(b))
		tw.WriteHeader(h)
		tw.Write(b)
	}
	tw.Close()
	zw.Close()
	return buf.Bytes()
}

func TestWrongKeyRejected(t *testing.T) {
	pub, priv := newKey(t)
	_, otherPriv := newKey(t)
	f := newFeedServer(t)
	m := newManager(t, f.URL+"/latest.json", pub, priv, "2026.01.01.1")
	tb := bundle(t, "2026.02.01.1", "0.3.0", nil)
	f.publish("2026.02.01.1", tb, Sign(tb, otherPriv), true)
	if _, err := m.Update(context.Background(), UpdateOptions{Manual: true}); !errors.Is(err, ErrSignature) {
		t.Fatalf("bundle signed with another key: %v", err)
	}
	// An extra trusted key (rules.feed.public_keys) makes the same bundle acceptable.
	m.Keys = append(m.Keys, otherPriv.Public().(ed25519.PublicKey))
	if _, err := m.Update(context.Background(), UpdateOptions{Manual: true}); err != nil {
		t.Fatalf("with the extra key: %v", err)
	}
	// An embedded bundle signed by an untrusted key is not used either.
	bad := newManager(t, "", pub, otherPriv, "2026.01.01.1")
	if _, _, err := bad.Active(); err == nil {
		t.Fatal("embedded bundle with a wrong signature was accepted")
	}
}

func TestDowngradeRefused(t *testing.T) {
	pub, priv := newKey(t)
	f := newFeedServer(t)
	m := newManager(t, f.URL+"/latest.json", pub, priv, "2026.03.01.1")
	old := bundle(t, "2026.02.01.1", "0.3.0", nil)
	f.publish("2026.02.01.1", old, Sign(old, priv), true)
	if _, err := m.Update(context.Background(), UpdateOptions{Manual: true}); !errors.Is(err, ErrDowngrade) {
		t.Fatalf("older latest.json: %v", err)
	}
	// Replay: latest.json names a newer version but serves an old, validly signed bundle.
	f.setLatest(func(l *Latest) { l.Version = "2026.04.01.1"; l.SHA256 = "" })
	if _, err := m.Update(context.Background(), UpdateOptions{Manual: true}); err == nil || !strings.Contains(err.Error(), "expected 2026.04.01.1") {
		t.Fatalf("replayed old bundle: %v", err)
	}
	if v, _ := active(t, m); v != "2026.03.01.1" {
		t.Fatalf("active %s", v)
	}
	// The feed never goes below the embedded bundle either: an installed older version loses to it.
	m2 := newManager(t, f.URL+"/latest.json", pub, priv, "2026.03.01.1")
	os.MkdirAll(m2.Dir, 0o700)
	if err := m2.store(mustParse(t, old), old, Sign(old, priv), origin{Source: SourceFeed}); err != nil {
		t.Fatal(err)
	}
	m2.setCurrent("2026.02.01.1")
	if v, src := active(t, m2); v != "2026.03.01.1" || src != SourceEmbedded {
		t.Fatalf("binary upgrade with an older installed version: %s %s", v, src)
	}
}

func mustParse(t *testing.T, tb []byte) *Bundle {
	t.Helper()
	b, err := ParseBundle(tb)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func TestMinFlytrap(t *testing.T) {
	pub, priv := newKey(t)
	f := newFeedServer(t)
	m := newManager(t, f.URL+"/latest.json", pub, priv, "2026.01.01.1")
	tb := bundle(t, "2026.02.01.1", "0.9.0", nil)
	f.publish("2026.02.01.1", tb, Sign(tb, priv), true)
	f.setLatest(func(l *Latest) { l.MinFlytrap = "0.9.0" })
	if _, err := m.Update(context.Background(), UpdateOptions{}); !errors.Is(err, ErrTooNew) {
		t.Fatalf("latest.json min_flytrap: %v", err)
	}
	f.setLatest(func(l *Latest) { l.MinFlytrap = "" }) // only the signed manifest says it
	if _, err := m.Update(context.Background(), UpdateOptions{}); !errors.Is(err, ErrTooNew) {
		t.Fatalf("manifest min_flytrap: %v", err)
	}
	m.Version = "dev" // development builds take anything
	if _, err := m.Update(context.Background(), UpdateOptions{}); err != nil {
		t.Fatalf("dev build: %v", err)
	}
}

func TestRollbackSkipsTheBadVersion(t *testing.T) {
	pub, priv := newKey(t)
	f := newFeedServer(t)
	m := newManager(t, f.URL+"/latest.json", pub, priv, "2026.01.01.1")
	ctx := context.Background()
	for _, v := range []string{"2026.02.01.1", "2026.03.01.1"} {
		tb := bundle(t, v, "0.3.0", nil)
		f.publish(v, tb, Sign(tb, priv), true)
		if _, err := m.Update(ctx, UpdateOptions{}); err != nil {
			t.Fatal(err)
		}
	}
	res, err := m.Rollback()
	if err != nil || res.Version != "2026.02.01.1" || res.Previous != "2026.03.01.1" {
		t.Fatalf("rollback: %+v %v", res, err)
	}
	if v, _ := active(t, m); v != "2026.02.01.1" {
		t.Fatalf("active after rollback: %s", v)
	}
	// Auto-update does not bring the rolled-back version back...
	if res, err := m.Update(ctx, UpdateOptions{}); err != nil || res.Changed {
		t.Fatalf("auto-update after rollback: %+v %v", res, err)
	}
	// ...a newer release does...
	tb := bundle(t, "2026.04.01.1", "0.3.0", nil)
	f.publish("2026.04.01.1", tb, Sign(tb, priv), true)
	if res, err := m.Update(ctx, UpdateOptions{}); err != nil || res.Version != "2026.04.01.1" {
		t.Fatalf("newer release: %+v %v", res, err)
	}
	// ...and so does asking for it.
	m.Rollback()
	m.Rollback() // to 2026.02.01.1
	tb3 := bundle(t, "2026.03.01.1", "0.3.0", nil)
	f.publish("2026.03.01.1", tb3, Sign(tb3, priv), true)
	if res, err := m.Update(ctx, UpdateOptions{Manual: true}); err != nil || res.Version != "2026.03.01.1" {
		t.Fatalf("manual update of a skipped version: %+v %v", res, err)
	}
	if st := m.Status(); len(st.Skipped) != 1 || st.Skipped[0] != "2026.04.01.1" {
		t.Fatalf("skipped: %v", st.Skipped)
	}
	// Down to the embedded bundle, then nothing older.
	for i := 0; i < 5; i++ {
		if _, err := m.Rollback(); err != nil {
			if !errors.Is(err, ErrNoRollback) {
				t.Fatal(err)
			}
			break
		}
	}
	if v, _ := active(t, m); v != "2026.01.01.1" {
		t.Fatalf("bottom: %s", v)
	}
}

func TestPinAndUnpin(t *testing.T) {
	pub, priv := newKey(t)
	f := newFeedServer(t)
	m := newManager(t, f.URL+"/latest.json", pub, priv, "2026.01.01.1")
	ctx := context.Background()
	for _, v := range []string{"2026.02.01.1", "2026.03.01.1"} {
		tb := bundle(t, v, "0.3.0", nil)
		f.publish(v, tb, Sign(tb, priv), v == "2026.03.01.1")
	}
	if _, err := m.Update(ctx, UpdateOptions{}); err != nil {
		t.Fatal(err)
	}
	// 2026.02.01.1 was never installed: pin downloads it (a downgrade, allowed when asked).
	res, err := m.Pin(ctx, "2026.02.01.1")
	if err != nil || res.Version != "2026.02.01.1" {
		t.Fatalf("pin: %+v %v", res, err)
	}
	if v, _ := active(t, m); v != "2026.02.01.1" {
		t.Fatalf("active: %s", v)
	}
	if res, err := m.Update(ctx, UpdateOptions{}); err != nil || res.Changed || !strings.Contains(res.Message, "pinned") {
		t.Fatalf("auto-update while pinned: %+v %v", res, err)
	}
	if _, err := m.Update(ctx, UpdateOptions{Manual: true}); err == nil {
		t.Fatal("manual update while pinned should say so")
	}
	if _, err := m.Rollback(); err == nil {
		t.Fatal("rollback while pinned should say so")
	}
	if _, err := m.Pin(ctx, "2026.09.01.1"); err == nil {
		t.Fatal("pinning a version the feed does not have")
	}
	if _, err := m.Pin(ctx, "latest"); err == nil {
		t.Fatal("pinning a non-version")
	}
	// The embedded version can be pinned without network.
	if res, err := m.Pin(ctx, "2026.01.01.1"); err != nil || res.Version != "2026.01.01.1" {
		t.Fatalf("pin embedded: %+v %v", res, err)
	}
	if _, err := m.Unpin(); err != nil {
		t.Fatal(err)
	}
	if res, err := m.Update(ctx, UpdateOptions{}); err != nil || res.Version != "2026.03.01.1" {
		t.Fatalf("after unpin: %+v %v", res, err)
	}
}

func TestKeepsThreeVersions(t *testing.T) {
	pub, priv := newKey(t)
	f := newFeedServer(t)
	m := newManager(t, f.URL+"/latest.json", pub, priv, "2026.01.01.1")
	for i := 2; i <= 6; i++ {
		v := fmt.Sprintf("2026.0%d.01.1", i)
		tb := bundle(t, v, "0.3.0", nil)
		f.publish(v, tb, Sign(tb, priv), true)
		if _, err := m.Update(context.Background(), UpdateOptions{}); err != nil {
			t.Fatal(err)
		}
	}
	if got := m.installed(); strings.Join(got, ",") != "2026.06.01.1,2026.05.01.1,2026.04.01.1" {
		t.Fatalf("installed: %v", got)
	}
}

func TestBundleRejectsBadContent(t *testing.T) {
	pub, priv := newKey(t)
	f := newFeedServer(t)
	m := newManager(t, f.URL+"/latest.json", pub, priv, "2026.01.01.1")
	// A rule that does not compile: the whole bundle is refused.
	tb := bundle(t, "2026.02.01.1", "0.3.0", map[string][]byte{"rules/FT-0002.yaml": []byte(ruleFile("FT-0002", "request.nope == 1"))})
	f.publish("2026.02.01.1", tb, Sign(tb, priv), true)
	if _, err := m.Update(context.Background(), UpdateOptions{}); err == nil || !strings.Contains(err.Error(), "FT-0002") {
		t.Fatalf("bundle with a broken rule: %v", err)
	}
	for _, name := range []string{"../evil.yaml", "/etc/x.yaml", "rules/../x.yaml", "other/x.yaml", "rules/x.sh", "rules/.hidden.yaml", "rules/a/b.yaml"} {
		if err := checkEntryName(name); err == nil {
			t.Errorf("entry %q accepted", name)
		}
	}
	// Unlisted and missing files.
	tb, _, _ = BuildBundle(Manifest{Version: "2026.02.01.1"}, map[string][]byte{"rules/FT-0001.yaml": []byte(ruleFile("FT-0001", "true"))})
	if _, err := ParseBundle(appendEntry(t, tb, "rules/FT-0009.yaml", []byte("x"))); err == nil {
		t.Error("unlisted file accepted")
	}
	if _, err := ParseBundle(appendEntry(t, tb, "rules/link.yaml", nil)); err == nil {
		t.Error("symlink accepted")
	}
	if _, err := ParseBundle([]byte("not gzip")); err == nil {
		t.Error("garbage accepted")
	}
}

// appendEntry rebuilds a tarball with one more entry (a symlink when data is nil).
func appendEntry(t *testing.T, tarball []byte, name string, data []byte) []byte {
	t.Helper()
	zr, _ := gzip.NewReader(bytes.NewReader(tarball))
	tr := tar.NewReader(zr)
	var buf bytes.Buffer
	zw := gzip.NewWriter(&buf)
	tw := tar.NewWriter(zw)
	for {
		h, err := tr.Next()
		if err != nil {
			break
		}
		body := new(bytes.Buffer)
		body.ReadFrom(tr)
		tw.WriteHeader(h)
		tw.Write(body.Bytes())
	}
	if data == nil {
		tw.WriteHeader(&tar.Header{Name: name, Typeflag: tar.TypeSymlink, Linkname: "/etc/passwd"})
	} else {
		tw.WriteHeader(&tar.Header{Name: name, Mode: 0o644, Size: int64(len(data)), Typeflag: tar.TypeReg})
		tw.Write(data)
	}
	tw.Close()
	zw.Close()
	return buf.Bytes()
}

func TestCorruptInstallFallsBack(t *testing.T) {
	pub, priv := newKey(t)
	f := newFeedServer(t)
	m := newManager(t, f.URL+"/latest.json", pub, priv, "2026.01.01.1")
	tb := bundle(t, "2026.02.01.1", "0.3.0", nil)
	f.publish("2026.02.01.1", tb, Sign(tb, priv), true)
	if _, err := m.Update(context.Background(), UpdateOptions{}); err != nil {
		t.Fatal(err)
	}
	// Someone edits the installed bundle: it no longer verifies, the embedded one takes over.
	p := filepath.Join(m.Dir, "2026.02.01.1", "bundle.tar.gz")
	b, _ := os.ReadFile(p)
	b[len(b)-10] ^= 1
	os.WriteFile(p, b, 0o600)
	if v, src := active(t, m); v != "2026.01.01.1" || src != SourceEmbedded {
		t.Fatalf("corrupt install: %s %s", v, src)
	}
	// And the next check repairs it.
	if res, err := m.Update(context.Background(), UpdateOptions{}); err != nil || res.Version != "2026.02.01.1" {
		t.Fatalf("repair: %+v %v", res, err)
	}
}

func TestSchedule(t *testing.T) {
	m := &Manager{Interval: 24 * time.Hour}
	now := time.Date(2026, 6, 1, 12, 0, 0, 0, time.UTC)
	for i := 0; i < 200; i++ {
		first := m.nextCheck(State{}, now, false)
		if d := first.Sub(now); d < time.Minute || d > 10*time.Minute {
			t.Fatalf("first check in %s", d)
		}
		last := now.Add(-time.Hour)
		next := m.nextCheck(State{LastCheck: &last}, now, false)
		if d := next.Sub(last); d < 22*time.Hour || d > 26*time.Hour {
			t.Fatalf("daily check after %s", d)
		}
		next = m.nextCheck(State{LastCheck: &now}, now, true)
		if d := next.Sub(now); d < 2*time.Hour || d > 4*time.Hour {
			t.Fatalf("retry after a failure in %s", d)
		}
		old := now.Add(-72 * time.Hour)
		if d := m.nextCheck(State{LastCheck: &old}, now, false).Sub(now); d < time.Minute || d > 5*time.Minute {
			t.Fatalf("overdue check in %s", d)
		}
	}
}

func TestRunAutoUpdates(t *testing.T) {
	pub, priv := newKey(t)
	f := newFeedServer(t)
	m := newManager(t, f.URL+"/latest.json", pub, priv, "2026.01.01.1")
	m.Interval = 200 * time.Millisecond
	tb := bundle(t, "2026.02.01.1", "0.3.0", nil)
	f.publish("2026.02.01.1", tb, Sign(tb, priv), true)
	changed := make(chan struct{}, 1)
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	defer func() { cancel(); <-done }()
	go func() { m.Run(ctx, func() { changed <- struct{}{} }); close(done) }()
	select {
	case <-changed:
	case <-time.After(10 * time.Second):
		t.Fatal("auto-update did not run")
	}
	if v, _ := active(t, m); v != "2026.02.01.1" {
		t.Fatalf("active: %s", v)
	}
	if st := m.Status(); st.NextCheck == nil {
		t.Fatal("next check not recorded")
	}
}

func TestVersions(t *testing.T) {
	for _, c := range []struct {
		a, b string
		want int
	}{{"2026.01.02.1", "2026.01.02.1", 0}, {"2026.01.02.10", "2026.01.02.9", 1}, {"2025.12.31.5", "2026.01.01.1", -1}, {"bad", "2026.01.01.1", -1}} {
		if got := CompareVersions(c.a, c.b); got != c.want {
			t.Errorf("CompareVersions(%s, %s) = %d", c.a, c.b, got)
		}
	}
	for _, c := range []struct {
		running, min string
		want         bool
	}{{"0.3.0", "0.3.0", true}, {"0.3.1", "0.3.0", true}, {"0.2.9", "0.3.0", false}, {"v1.0.0-rc1", "0.9.0", true},
		{"dev", "9.9.9", true}, {"0.3.0", "", true}, {"0.3.0", "junk", false}, {"0.10.0", "0.9.0", true}} {
		if got := Satisfies(c.running, c.min); got != c.want {
			t.Errorf("Satisfies(%s, %s) = %v", c.running, c.min, got)
		}
	}
	if _, err := TrustedKeys([]string{"not-a-key"}); err == nil {
		t.Error("bad public key accepted")
	}
}
