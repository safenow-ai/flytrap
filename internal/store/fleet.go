package store

import (
	"encoding/json"
	"math"
	"time"

	"github.com/safenow-ai/flytrap/internal/model"
)

// Queries for the fleet connector (docs/fleet.md): events by ascending ID after a cursor and
// incidents by last activity after a time.

// EventsAfter returns up to limit events with an ID above after, in ascending ID order, each with
// its incident's verdict label.
func (s *Store) EventsAfter(after int64, limit int) ([]EventRow, error) {
	if limit <= 0 {
		limit = 500
	}
	rows, err := s.db.Query(`SELECT `+eventColsE+`, COALESCE(json_extract(i.verdict,'$.label'),'') FROM events e
		LEFT JOIN incidents i ON i.id=e.incident_id WHERE e.id>? ORDER BY e.id LIMIT ?`, after, limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []EventRow
	for rows.Next() {
		r, err := scanEventRow(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, r)
	}
	return out, rows.Err()
}

func scanEventRow(rows interface{ Scan(...any) error }) (EventRow, error) {
	var r EventRow
	var h, d string
	var t int64
	if err := rows.Scan(&r.ID, &r.IncidentID, &r.DecoyID, &r.DecoyType, &r.Kind, &r.Protocol, &r.SourceIP, &r.UserAgent,
		&r.Method, &r.Path, &h, &d, &t, &r.Label); err != nil {
		return r, err
	}
	r.Headers, r.Detail = nil, nil
	_ = json.Unmarshal([]byte(h), &r.Headers)
	_ = json.Unmarshal([]byte(d), &r.Detail)
	r.Time = fromTS(t)
	return r, nil
}

// MaxEventID is the highest event ID this database has handed out (0 for a new database). Events
// use AUTOINCREMENT, so IDs are never reused, even after retention deletes old events.
func (s *Store) MaxEventID() (int64, error) {
	var seq, maxID int64
	_ = s.db.QueryRow(`SELECT COALESCE(MAX(seq),0) FROM sqlite_sequence WHERE name='events'`).Scan(&seq)
	if err := s.db.QueryRow(`SELECT COALESCE(MAX(id),0) FROM events`).Scan(&maxID); err != nil {
		return 0, err
	}
	return max(seq, maxID), nil
}

// CountEventsAfter counts events with an ID above after.
func (s *Store) CountEventsAfter(after int64) (int, error) {
	var n int
	err := s.db.QueryRow(`SELECT COUNT(*) FROM events WHERE id>?`, after).Scan(&n)
	return n, err
}

// IncidentsSince returns up to limit incidents (test incidents included) last seen at or after t,
// least recently active first.
func (s *Store) IncidentsSince(t time.Time, limit int) ([]*model.Incident, error) {
	if limit <= 0 {
		limit = 200
	}
	rows, err := s.db.Query(`SELECT `+incidentCols+` FROM incidents WHERE last_seen>=? ORDER BY last_seen, id LIMIT ?`, since(t), limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []*model.Incident
	for rows.Next() {
		in, err := scanIncident(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, in)
	}
	return out, rows.Err()
}

// CountIncidentsLastSeenSince counts incidents (test incidents included) last seen at or after t.
func (s *Store) CountIncidentsLastSeenSince(t time.Time) (int, error) {
	var n int
	err := s.db.QueryRow(`SELECT COUNT(*) FROM incidents WHERE last_seen>=?`, since(t)).Scan(&n)
	return n, err
}

// since is t as a timestamp; the zero time matches everything.
func since(t time.Time) int64 {
	if t.IsZero() {
		return math.MinInt64
	}
	return ts(t)
}
