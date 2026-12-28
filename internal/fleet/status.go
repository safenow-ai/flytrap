package fleet

import (
	"time"

	"github.com/safenow-ai/flytrap/internal/config"
)

// Status is what `flytrap fleet status` shows. It is read from the files the connector keeps, so it
// works whether or not `flytrap up` is running.
type Status struct {
	Configured       bool          `json:"configured"`
	Source           string        `json:"source"` // config (fleet.token) | saved (flytrap connect) | enroll (fleet.enroll_token, not enrolled yet)
	URL              string        `json:"url"`
	SensorID         string        `json:"sensor_id"`
	Name             string        `json:"name"`
	LastSync         *time.Time    `json:"last_sync"`
	LastAttempt      *time.Time    `json:"last_attempt"`
	LastError        string        `json:"last_error"`
	LastErrorAt      *time.Time    `json:"last_error_at"`
	Stopped          string        `json:"stopped"`
	PolicyVersion    int64         `json:"policy_version"`
	PolicyErrors     []PolicyError `json:"policy_errors"`
	EventsThrough    int64         `json:"events_through"`
	IncidentsThrough *time.Time    `json:"incidents_through"`
	PendingEvents    *int          `json:"pending_events"`    // nil when the database could not be read
	PendingIncidents *int          `json:"pending_incidents"` // incidents last seen at or after the acknowledged time
	PendingResults   int           `json:"pending_command_results"`
	Error            string        `json:"error,omitempty"` // a configuration problem
}

// Counter counts what is waiting to be sent (*store.Store implements it).
type Counter interface {
	CountEventsAfter(after int64) (int, error)
	CountIncidentsLastSeenSince(t time.Time) (int, error)
}

// ReadStatus builds the status from the config, the saved files and (when db is not nil) the
// database.
func ReadStatus(home string, cfg config.Fleet, hostname string, db Counter) Status {
	out := Status{PolicyErrors: []PolicyError{}}
	r, err := Resolve(home, cfg, hostname)
	if err != nil {
		out.Error = err.Error()
	}
	out.Source, out.Configured = r.Source, r.Source != ""
	out.URL, out.SensorID, out.Name = r.Creds.URL, r.Creds.SensorID, r.Creds.Name
	st := loadState(home)
	if out.Configured && (st.URL == "" || st.URL == out.URL) {
		out.LastSync, out.LastAttempt, out.LastError, out.LastErrorAt, out.Stopped = st.LastSync, st.LastAttempt, st.LastError, st.LastErrorAt, st.Stopped
		out.EventsThrough, out.IncidentsThrough, out.PendingResults = st.EventsThrough, st.IncidentsThrough, len(st.PendingResults)
		if out.SensorID == "" {
			out.SensorID = st.SensorID
		}
		if st.PolicyErrors != nil {
			out.PolicyErrors = st.PolicyErrors
		}
	}
	if p := loadPolicy(home); p != nil && out.Configured {
		out.PolicyVersion = p.Version
	}
	if db != nil && out.Configured {
		if n, err := db.CountEventsAfter(out.EventsThrough); err == nil {
			out.PendingEvents = &n
		}
		var since time.Time
		if out.IncidentsThrough != nil {
			since = *out.IncidentsThrough
		}
		if n, err := db.CountIncidentsLastSeenSince(since); err == nil {
			out.PendingIncidents = &n
		}
	}
	return out
}
