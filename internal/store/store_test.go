package store

import (
	"database/sql"
	"path/filepath"
	"testing"
	"time"

	"github.com/safenow-ai/flytrap/internal/model"
)

func TestPlannedCleanupAndRetention(t *testing.T) {
	s, err := Open(":memory:")
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	old := time.Now().Add(-2 * time.Hour)
	if err := s.AddAWSKey(AWSKey{AccessKeyID: "AKIAAAAAAAAAAAAAAAAA", SecretAccessKey: "x"}); err != nil {
		t.Fatal(err)
	}
	d := &model.Decoy{ID: "dcy_1", Type: model.TypeAWSKey, Status: model.StatusPlanned, CreatedAt: old,
		Tokens: []model.Token{{Value: "AKIAAAAAAAAAAAAAAAAA", Kind: model.KindAWSKey}}}
	if err := s.SaveDecoy(d); err != nil {
		t.Fatal(err)
	}
	if _, err := s.AllocateAWSKey("dcy_1"); err != nil {
		t.Fatal(err)
	}
	if _, err := s.AllocateAWSKey("dcy_2"); err != ErrNotFound {
		t.Fatalf("pool should be empty, got %v", err)
	}
	if toks, _ := s.LiveTokens(); len(toks) != 0 {
		t.Fatal("planned decoy tokens must not be live")
	}
	if err := s.DeletePlannedBefore(time.Now().Add(-time.Hour)); err != nil {
		t.Fatal(err)
	}
	if _, err := s.GetDecoy("dcy_1"); err != ErrNotFound {
		t.Fatal("stale planned decoy kept")
	}
	if k, err := s.AllocateAWSKey("dcy_3"); err != nil || k.AccessKeyID != "AKIAAAAAAAAAAAAAAAAA" {
		t.Fatalf("key not returned to the pool: %v", err)
	}

	in := &model.Incident{ID: "inc_1", SourceIP: "203.0.113.7", FirstSeen: old, LastSeen: old}
	s.SaveIncident(in)
	s.InsertEvent(&model.Event{IncidentID: "inc_1", Kind: "beacon", Protocol: "http", SourceIP: "203.0.113.7", Time: old})
	s.InsertEvent(&model.Event{Kind: "probe", Protocol: "http", SourceIP: "203.0.113.7", Time: time.Now()})
	n, err := s.Purge(time.Now().Add(-time.Hour))
	if err != nil || n != 1 {
		t.Fatalf("purged %d %v", n, err)
	}
	if _, err := s.GetIncident("inc_1"); err != ErrNotFound {
		t.Fatal("old incident kept")
	}
	if evs, _ := s.RecentEvents(10); len(evs) != 1 {
		t.Fatalf("recent events kept: %d", len(evs))
	}
}

// A database written before incidents had an attribution column is migrated in place, and the new
// column round-trips.
func TestMigrationAddsAttribution(t *testing.T) {
	path := filepath.Join(t.TempDir(), "old.db")
	db, err := sql.Open("sqlite", "file:"+path)
	if err != nil {
		t.Fatal(err)
	}
	// The v0.2 incidents table.
	if _, err := db.Exec(`CREATE TABLE incidents (
  id TEXT PRIMARY KEY, source_ip TEXT NOT NULL, asn TEXT NOT NULL DEFAULT '', user_agent TEXT NOT NULL DEFAULT '',
  first_seen INTEGER NOT NULL, last_seen INTEGER NOT NULL, event_count INTEGER NOT NULL DEFAULT 0,
  decoy_ids TEXT NOT NULL DEFAULT '[]', verdict TEXT NOT NULL DEFAULT '{}', tarpit_requests INTEGER NOT NULL DEFAULT 0,
  tarpit_seconds REAL NOT NULL DEFAULT 0, internal INTEGER NOT NULL DEFAULT 0, test INTEGER NOT NULL DEFAULT 0,
  alert_state TEXT NOT NULL DEFAULT '{}');
INSERT INTO incidents(id,source_ip,first_seen,last_seen) VALUES('inc_old','203.0.113.7',1,2);`); err != nil {
		t.Fatal(err)
	}
	db.Close()
	for i := 0; i < 2; i++ { // the second open must find the column and leave it alone
		s, err := Open(path)
		if err != nil {
			t.Fatalf("open %d: %v", i, err)
		}
		in, err := s.GetIncident("inc_old")
		if err != nil {
			t.Fatal(err)
		}
		if i == 0 {
			if len(in.Attribution) != 0 {
				t.Fatalf("old incident attribution = %v", in.Attribution)
			}
			in.Attribution = map[string]string{"model": "gpt-5", "client": "openhands"}
			if err := s.SaveIncident(in); err != nil {
				t.Fatal(err)
			}
		} else if in.Attribution["model"] != "gpt-5" || in.Attribution["client"] != "openhands" {
			t.Fatalf("attribution after reopen = %v", in.Attribution)
		}
		s.Close()
	}
}
