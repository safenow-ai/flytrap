//go:build linux

package watch_test

import (
	"bytes"
	"context"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/safenow-ai/flytrap/internal/lab"
	"github.com/safenow-ai/flytrap/internal/model"
	"github.com/safenow-ai/flytrap/internal/plant"
	"github.com/safenow-ai/flytrap/internal/tailor"
	"github.com/safenow-ai/flytrap/internal/watch"
)

type syncBuf struct {
	mu sync.Mutex
	b  bytes.Buffer
}

func (s *syncBuf) Write(p []byte) (int, error) { s.mu.Lock(); defer s.mu.Unlock(); return s.b.Write(p) }
func (s *syncBuf) String() string              { s.mu.Lock(); defer s.mu.Unlock(); return s.b.String() }

func newRange(t *testing.T) *lab.Range {
	t.Helper()
	rg, err := lab.NewRange(lab.RangeOptions{})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(rg.Close)
	return rg
}

// start runs a watcher for the lab host and waits until it is ready.
func start(t *testing.T, rg *lab.Range, paths ...string) *syncBuf {
	t.Helper()
	out := &syncBuf{}
	ready := make(chan struct{})
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	w := &watch.Watcher{Server: rg.Client, Host: "lab", Paths: paths, Refresh: 300 * time.Millisecond, Out: out, Ready: ready,
		Log: func(s string) { t.Log(s) }}
	go func() { done <- w.Run(ctx) }()
	t.Cleanup(func() {
		cancel()
		select {
		case err := <-done:
			if err != nil {
				t.Errorf("watcher: %v", err)
			}
		case <-time.After(3 * time.Second):
			t.Error("watcher did not stop")
		}
	})
	select {
	case <-ready:
	case err := <-done:
		t.Fatalf("watcher stopped: %v", err)
	case <-time.After(5 * time.Second):
		t.Fatal("watcher not ready")
	}
	return out
}

func opens(t *testing.T, rg *lab.Range) []model.Event {
	t.Helper()
	evs, err := rg.Store.RecentEvents(1000)
	if err != nil {
		t.Fatal(err)
	}
	var out []model.Event
	for _, e := range evs {
		if e.Kind == model.KindFileOpen {
			out = append(out, e)
		}
	}
	return out
}

func waitOpens(t *testing.T, rg *lab.Range, n int, within time.Duration) []model.Event {
	t.Helper()
	deadline := time.Now().Add(within)
	for {
		got := opens(t, rg)
		if len(got) >= n {
			return got
		}
		if time.Now().After(deadline) {
			t.Fatalf("want %d file-open events within %s, got %d", n, within, len(got))
		}
		time.Sleep(25 * time.Millisecond)
	}
}

func cat(t *testing.T, path string) {
	t.Helper()
	if _, err := os.ReadFile(path); err != nil {
		t.Fatal(err)
	}
}

// decoyFiles splits the lab's files into watched decoy files, the pre-existing file decoys were
// appended to, and an ordinary file.
func decoyFiles(t *testing.T, rg *lab.Range) (created []string, appended, plain string) {
	t.Helper()
	ds, err := rg.Client.Manifest()
	if err != nil {
		t.Fatal(err)
	}
	isDecoy := map[string]bool{}
	for _, d := range ds {
		p := filepath.Join(d.Root, d.File)
		isDecoy[p] = true
		if d.Watchable() {
			created = append(created, p)
		} else if d.Mode == "append" {
			appended = p
		}
	}
	err = filepath.WalkDir(rg.Dir, func(p string, de os.DirEntry, err error) error {
		if err == nil && !de.IsDir() && !isDecoy[p] && plain == "" {
			plain = p
		}
		return err
	})
	if err != nil || len(created) < 3 || appended == "" || plain == "" {
		t.Fatalf("lab layout: created=%v appended=%q plain=%q err=%v", created, appended, plain, err)
	}
	return created, appended, plain
}

// Opening a decoy file is reported within moments; the incident is labelled from the host's reads.
// Ordinary files and real files with an appended decoy never are, and one file is reported at most
// once per debounce window.
func TestWatchReportsDecoyReads(t *testing.T) {
	rg := newRange(t)
	created, appended, plain := decoyFiles(t, rg)
	out := start(t, rg, rg.Dir)
	if !strings.HasPrefix(out.String(), "watching ") || !strings.Contains(out.String(), " decoy files") {
		t.Fatalf("ready line = %q", out.String())
	}
	if want := len(watch.Targets(mustManifest(t, rg), "lab", nil)); !strings.HasPrefix(out.String(), "watching "+strconv.Itoa(want)+" decoy files") {
		t.Errorf("ready line = %q, want %d files", out.String(), want)
	}

	cat(t, appended)
	cat(t, plain)
	time.Sleep(700 * time.Millisecond)
	if n := len(opens(t, rg)); n != 0 {
		t.Fatalf("non-decoy or appended-to files reported: %d events", n)
	}

	began := time.Now()
	cat(t, created[0])
	got := waitOpens(t, rg, 1, 2*time.Second)
	t.Logf("reported in %s", time.Since(began).Round(time.Millisecond))
	e := got[0]
	if e.Detail["path"] != created[0] || e.SourceIP != "host:lab" || e.Protocol != "host" || e.DecoyID == "" || e.IncidentID == "" {
		t.Errorf("event = %+v", e)
	}
	cat(t, created[0]) // debounced
	time.Sleep(500 * time.Millisecond)
	if n := len(opens(t, rg)); n != 1 {
		t.Errorf("debounce: %d events for one file", n)
	}

	cat(t, created[1])
	cat(t, created[2])
	waitOpens(t, rg, 3, 2*time.Second)
	// The incident's verdict is updated after the event is stored; under -race that can lag the
	// event by a moment, so poll for it.
	var in *model.Incident
	for deadline := time.Now().Add(2 * time.Second); ; time.Sleep(50 * time.Millisecond) {
		got, err := rg.Store.GetIncident(e.IncidentID)
		if err != nil {
			t.Fatal(err)
		}
		in = got
		if strings.Contains(strings.Join(in.Verdict.Evidence, ","), "rapid_decoy_reads:3") || time.Now().After(deadline) {
			break
		}
	}
	if in.Verdict.Label != model.LabelAIAgent || !strings.Contains(strings.Join(in.Verdict.Evidence, ","), "rapid_decoy_reads:3") {
		t.Errorf("verdict = %+v", in.Verdict)
	}
}

// flytrap remove reads (and deletes) every decoy file: none of that may be reported.
func TestWatchIgnoresRemove(t *testing.T) {
	rg := newRange(t)
	created, _, _ := decoyFiles(t, rg)
	start(t, rg)
	cat(t, created[0]) // the watcher is live
	waitOpens(t, rg, 1, 2*time.Second)
	out, err := plant.Remove(rg.Client, plant.RemoveOptions{Root: rg.Dir, Host: "lab"})
	if err != nil || len(out) == 0 {
		t.Fatalf("remove: %v %v", out, err)
	}
	for _, r := range out {
		if r.Status != "removed" {
			t.Fatalf("remove: %+v", r)
		}
	}
	time.Sleep(time.Second)
	if n := len(opens(t, rg)); n != 1 {
		t.Fatalf("flytrap remove was reported as %d file opens", n-1)
	}
}

// Re-running flytrap plant on a host reads (and appends to) decoy files Flytrap created earlier:
// none of that may be reported either.
func TestWatchIgnoresReplant(t *testing.T) {
	rg := newRange(t)
	home := filepath.Join(t.TempDir(), "home")
	if err := os.MkdirAll(home, 0o755); err != nil {
		t.Fatal(err)
	}
	packs, err := plant.LoadPacks()
	if err != nil {
		t.Fatal(err)
	}
	plantHome := func() *plant.Result {
		t.Helper()
		o := lab.PlantOptions(home, rg.TrapURL, rg.PGAddr, "lab", packs)
		o.Profile = "server"
		if err := plant.Quiet(rg.Client, o.Host, o.Root); err != nil { // what cmdPlant does before naming
			t.Fatal(err)
		}
		o.Tailor = tailor.Heuristic(home)
		res, err := plant.Prepare(rg.Client, o, true)
		if err != nil {
			t.Fatal(err)
		}
		if err := plant.Apply(rg.Client, o, res); err != nil {
			t.Fatal(err)
		}
		return res
	}
	plantHome()
	pgpass := filepath.Join(home, ".pgpass")
	notes := filepath.Join(home, "handover-notes.md")
	for _, p := range []string{pgpass, notes} {
		if _, err := os.Stat(p); err != nil {
			t.Fatalf("server profile did not create %s: %v", p, err)
		}
	}
	start(t, rg, home)
	cat(t, notes) // the watcher is live
	waitOpens(t, rg, 1, 2*time.Second)

	res := plantHome() // appends a second entry to .pgpass, which Flytrap created
	var appended bool
	for _, r := range res.Rendered {
		appended = appended || r.File == ".pgpass"
	}
	if !appended {
		t.Fatal("re-plant did not touch .pgpass")
	}
	time.Sleep(time.Second)
	if n := len(opens(t, rg)); n != 1 {
		t.Fatalf("re-planting was reported as %d file opens", n-1)
	}
}

func mustManifest(t *testing.T, rg *lab.Range) []*model.Decoy {
	t.Helper()
	ds, err := rg.Client.Manifest()
	if err != nil {
		t.Fatal(err)
	}
	return ds
}
