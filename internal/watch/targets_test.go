package watch

import (
	"testing"

	"github.com/safenow-ai/flytrap/internal/model"
)

// Only files that exist solely as decoys, planted on this host and under the given paths, are
// watched.
func TestTargets(t *testing.T) {
	d := func(id, host, mode, file, status string, created bool) *model.Decoy {
		m := map[string]string{}
		if created {
			m["created_file"] = "true"
		}
		return &model.Decoy{ID: id, Host: host, Root: "/home/u", File: file, Mode: mode, Status: status, Meta: m}
	}
	ds := []*model.Decoy{
		d("create", "web-1", "create", "handover-notes.md", model.StatusActive, false),
		d("pgpass1", "web-1", "append", ".pgpass", model.StatusActive, true),
		d("pgpass2", "web-1", "append", ".pgpass", model.StatusActive, true),
		d("appended", "web-1", "append", "app/.env", model.StatusActive, false),
		d("elsewhere", "web-2", "create", "notes.md", model.StatusActive, false),
		d("removed", "web-1", "create", "old.md", model.StatusRemoved, false),
		d("ci", "web-1", "ci", "", model.StatusActive, false),
		d("deep", "web-1", "create", "repo/docs/runbook.md", model.StatusActive, false),
	}
	got := Targets(ds, "web-1", nil)
	if len(got) != 3 || len(got["/home/u/.pgpass"]) != 2 || got["/home/u/handover-notes.md"] == nil || got["/home/u/repo/docs/runbook.md"] == nil {
		t.Errorf("targets = %v", got)
	}
	got = Targets(ds, "web-1", []string{"/home/u/repo"})
	if len(got) != 1 || got["/home/u/repo/docs/runbook.md"] == nil {
		t.Errorf("targets under /home/u/repo = %v", got)
	}
	if got = Targets(ds, "web-1", []string{"/home/u/.pgpass"}); len(got) != 1 {
		t.Errorf("a file path selects that file: %v", got)
	}
}
