package store

import (
	"testing"
	"time"

	"github.com/NishantChandla/flytrap/internal/model"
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
