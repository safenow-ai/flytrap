package trap

import (
	"net/http"
	"path/filepath"
	"time"

	"github.com/safenow-ai/flytrap/internal/attrib"
	"github.com/safenow-ai/flytrap/internal/model"
)

// Host-side tripwires: `flytrap watch` sees a decoy file being opened and reports it here. There is
// no IP for such a touch; the source is the host ("host:<hostname>").

// Quiet leases cap how long file opens of a decoy are ignored while flytrap plant or remove works on
// its file (they read and rewrite decoy files themselves).
const (
	DefaultQuiet = 2 * time.Minute
	MaxQuiet     = 10 * time.Minute
)

// Quiet ignores file-open reports for these decoys until d from now. flytrap plant and remove call it
// before they read or write decoy files, so their own opens never raise an alert. It returns how many
// decoys were quieted.
func (s *Server) Quiet(ids []string, d time.Duration) int {
	if d <= 0 {
		d = DefaultQuiet
	}
	d = min(d, MaxQuiet)
	until := time.Now().Add(d)
	s.quietMu.Lock()
	defer s.quietMu.Unlock()
	if s.quiet == nil {
		s.quiet = map[string]time.Time{}
	}
	now := time.Now()
	for id, t := range s.quiet {
		if now.After(t) {
			delete(s.quiet, id)
		}
	}
	n := 0
	for _, id := range ids {
		if _, err := s.st.GetDecoy(id); err != nil {
			continue
		}
		if until.After(s.quiet[id]) {
			s.quiet[id] = until
		}
		n++
	}
	return n
}

func (s *Server) quieted(id string, now time.Time) bool {
	s.quietMu.Lock()
	defer s.quietMu.Unlock()
	t, ok := s.quiet[id]
	return ok && now.Before(t)
}

// FileOpen is one report from flytrap watch: a file was opened on a host. Several decoys can live in
// one file (stacked appends to a file Flytrap created).
type FileOpen struct {
	Host     string   `json:"host"`
	Path     string   `json:"path"`
	DecoyIDs []string `json:"decoy_ids"`
}

// FileOpenResult says what was recorded.
type FileOpenResult struct {
	Recorded   int               `json:"recorded"`
	IncidentID string            `json:"incident_id,omitempty"`
	Ignored    map[string]string `json:"ignored,omitempty"` // decoy ID -> reason
}

// RecordFileOpen turns a watcher report into decoy touches. A report only counts for an active decoy
// planted on that host at that exact path, in a file Flytrap created; decoys being planted or removed
// right now (quiet) and removed decoys are ignored, so flytrap's own file work never alerts.
func (s *Server) RecordFileOpen(fo FileOpen) (FileOpenResult, error) {
	res := FileOpenResult{Ignored: map[string]string{}}
	host := attrib.Clean(fo.Host)
	now := time.Now().UTC()
	for _, id := range fo.DecoyIDs {
		if len(res.Ignored)+res.Recorded >= 32 {
			break
		}
		d, err := s.st.GetDecoy(id)
		switch {
		case err != nil:
			res.Ignored[attrib.Clean(id)] = "unknown decoy"
			continue
		case d.Status != model.StatusActive:
			res.Ignored[id] = "decoy is " + d.Status
			continue
		case !d.Watchable():
			res.Ignored[id] = "not a file Flytrap created"
			continue
		case d.Host != host:
			res.Ignored[id] = "planted on another host"
			continue
		case filepath.Clean(fo.Path) != filepath.Join(d.Root, d.File):
			res.Ignored[id] = "path does not match the manifest"
			continue
		case s.quieted(id, now):
			res.Ignored[id] = "flytrap plant/remove is working on this file"
			continue
		}
		path := filepath.Join(d.Root, d.File)
		inc, err := s.Record(model.Event{DecoyID: d.ID, Kind: model.KindFileOpen, Protocol: "host", SourceIP: "host:" + host,
			Method: "open", Path: path, Detail: map[string]any{"path": path, "host": host}, Time: now})
		if err != nil {
			return res, err
		}
		res.Recorded++
		if inc != nil {
			res.IncidentID = inc.ID
		}
	}
	if len(res.Ignored) == 0 {
		res.Ignored = nil
	}
	return res, nil
}

func (s *Server) apiFileOpen(w http.ResponseWriter, r *http.Request) {
	var fo FileOpen
	if err := readJSON(r, &fo); err != nil {
		apiErr(w, 400, err)
		return
	}
	res, err := s.RecordFileOpen(fo)
	if err != nil {
		apiErr(w, 500, err)
		return
	}
	writeJSON(w, 200, res)
}

func (s *Server) apiQuiet(w http.ResponseWriter, r *http.Request) {
	var req struct {
		IDs     []string `json:"decoy_ids"`
		Seconds int      `json:"seconds"`
	}
	if err := readJSON(r, &req); err != nil {
		apiErr(w, 400, err)
		return
	}
	writeJSON(w, 200, map[string]int{"quieted": s.Quiet(req.IDs, time.Duration(req.Seconds)*time.Second)})
}
