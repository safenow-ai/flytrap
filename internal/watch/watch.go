// Package watch is the host side of file-read tripwires (`flytrap watch`): it watches the decoy files
// Flytrap created on this host and reports every open to the trap server, so a decoy that is read but
// not (yet) used still raises an alert.
//
// Only files that exist solely as decoys are watched: whole files Flytrap created, and append targets
// Flytrap created for a create_missing pack. A real file Flytrap appended a decoy to is read by its own
// application all the time and is never watched. Linux only (inotify); elsewhere Run returns
// ErrUnsupported.
package watch

import (
	"context"
	"errors"
	"fmt"
	"io"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/safenow-ai/flytrap/internal/model"
	"github.com/safenow-ai/flytrap/internal/trap"
)

// ErrUnsupported is returned by Run on systems without inotify.
var ErrUnsupported = errors.New("file-read tripwires need Linux (inotify)")

// Server is the part of the admin API the watcher uses.
type Server interface {
	Manifest() ([]*model.Decoy, error)
	FileOpen(fo trap.FileOpen) (trap.FileOpenResult, error)
}

// Defaults.
const (
	DefaultDebounce = 10 * time.Second // at most one report per file in this window
	DefaultRefresh  = 30 * time.Second // how often the decoy list is re-read (new plants, removals)
)

// Watcher watches one host's decoy files.
type Watcher struct {
	Server   Server
	Host     string   // this host's name, as flytrap plant recorded it
	Paths    []string // only decoys under these absolute paths ("" or none: every decoy on this host)
	Debounce time.Duration
	Refresh  time.Duration
	Out      io.Writer     // the "watching N decoy files" line (stdout in the CLI)
	Log      func(string)  // progress and errors (stderr in the CLI); may be nil
	Ready    chan struct{} // closed once the first watches are in place; may be nil

	mu   sync.Mutex
	last map[string]time.Time // path -> last report
}

// Targets returns the decoy files to watch, by absolute path (several decoys can share one file).
func Targets(ds []*model.Decoy, host string, paths []string) map[string][]string {
	out := map[string][]string{}
	for _, d := range ds {
		if d.Status != model.StatusActive || d.Host != host || !d.Watchable() {
			continue
		}
		p := filepath.Join(d.Root, d.File)
		if !underAny(p, paths) {
			continue
		}
		out[p] = append(out[p], d.ID)
	}
	for p := range out {
		sort.Strings(out[p])
	}
	return out
}

func underAny(p string, roots []string) bool {
	if len(roots) == 0 {
		return true
	}
	for _, r := range roots {
		if r == "" {
			return true
		}
		rel, err := filepath.Rel(r, p)
		if err == nil && rel != ".." && !strings.HasPrefix(rel, ".."+string(filepath.Separator)) {
			return true
		}
	}
	return false
}

func (w *Watcher) logf(format string, a ...any) {
	if w.Log != nil {
		w.Log(fmt.Sprintf(format, a...))
	}
}

func (w *Watcher) targets() (map[string][]string, error) {
	ds, err := w.Server.Manifest()
	if err != nil {
		return nil, err
	}
	return Targets(ds, w.Host, w.Paths), nil
}

// opened is called for every open of a watched file. Reports are debounced per file and sent
// without blocking the event loop.
func (w *Watcher) opened(path string, ids []string, now time.Time) bool {
	deb := w.Debounce
	if deb <= 0 {
		deb = DefaultDebounce
	}
	w.mu.Lock()
	if w.last == nil {
		w.last = map[string]time.Time{}
	}
	if t, ok := w.last[path]; ok && now.Sub(t) < deb {
		w.mu.Unlock()
		return false
	}
	w.last[path] = now
	w.mu.Unlock()
	go func() {
		res, err := w.Server.FileOpen(trap.FileOpen{Host: w.Host, Path: path, DecoyIDs: ids})
		switch {
		case err != nil:
			w.logf("watch: report %s: %v", path, err)
		case res.Recorded > 0:
			w.logf("watch: %s opened: reported (incident %s)", path, res.IncidentID)
		}
	}()
	return true
}

// Run watches until ctx is done. It prints "watching N decoy files" once the watches are in place.
func (w *Watcher) Run(ctx context.Context) error {
	return w.run(ctx)
}
