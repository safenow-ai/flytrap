// Package store keeps the manifest, events and incidents in one SQLite file (pure Go, no CGO).
package store

import (
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"sync"
	"time"

	"github.com/safenow-ai/flytrap/internal/model"
	_ "modernc.org/sqlite"
)

// ErrNotFound is returned when a row does not exist.
var ErrNotFound = errors.New("not found")

// Store wraps the SQLite database. A single connection serialises writes, which is plenty for a trap
// server and avoids SQLITE_BUSY.
type Store struct {
	db *sql.DB
	mu sync.Mutex
}

const schema = `
CREATE TABLE IF NOT EXISTS decoys (
  id TEXT PRIMARY KEY, type TEXT NOT NULL, pack_id TEXT NOT NULL DEFAULT '', location TEXT NOT NULL DEFAULT '',
  host TEXT NOT NULL DEFAULT '', root TEXT NOT NULL DEFAULT '', file TEXT NOT NULL DEFAULT '', mode TEXT NOT NULL DEFAULT '',
  inserted TEXT NOT NULL DEFAULT '', created_dirs TEXT NOT NULL DEFAULT '[]', parent_id TEXT NOT NULL DEFAULT '',
  status TEXT NOT NULL, meta TEXT NOT NULL DEFAULT '{}', created_at INTEGER NOT NULL, removed_at INTEGER, last_tripped_at INTEGER
);
CREATE TABLE IF NOT EXISTS tokens (value TEXT PRIMARY KEY, decoy_id TEXT NOT NULL, kind TEXT NOT NULL);
CREATE INDEX IF NOT EXISTS tokens_decoy ON tokens(decoy_id);
CREATE TABLE IF NOT EXISTS events (
  id INTEGER PRIMARY KEY AUTOINCREMENT, incident_id TEXT NOT NULL DEFAULT '', decoy_id TEXT NOT NULL DEFAULT '',
  decoy_type TEXT NOT NULL DEFAULT '', kind TEXT NOT NULL, protocol TEXT NOT NULL, source_ip TEXT NOT NULL,
  user_agent TEXT NOT NULL DEFAULT '', method TEXT NOT NULL DEFAULT '', path TEXT NOT NULL DEFAULT '',
  headers TEXT NOT NULL DEFAULT '{}', detail TEXT NOT NULL DEFAULT '{}', ts INTEGER NOT NULL
);
CREATE INDEX IF NOT EXISTS events_incident ON events(incident_id);
CREATE INDEX IF NOT EXISTS events_source ON events(source_ip, ts);
CREATE TABLE IF NOT EXISTS incidents (
  id TEXT PRIMARY KEY, source_ip TEXT NOT NULL, asn TEXT NOT NULL DEFAULT '', user_agent TEXT NOT NULL DEFAULT '',
  first_seen INTEGER NOT NULL, last_seen INTEGER NOT NULL, event_count INTEGER NOT NULL DEFAULT 0,
  decoy_ids TEXT NOT NULL DEFAULT '[]', verdict TEXT NOT NULL DEFAULT '{}', tarpit_requests INTEGER NOT NULL DEFAULT 0,
  tarpit_seconds REAL NOT NULL DEFAULT 0, internal INTEGER NOT NULL DEFAULT 0, test INTEGER NOT NULL DEFAULT 0,
  alert_state TEXT NOT NULL DEFAULT '{}', attribution TEXT NOT NULL DEFAULT '{}'
);
CREATE INDEX IF NOT EXISTS incidents_source ON incidents(source_ip, last_seen);
CREATE TABLE IF NOT EXISTS aws_keys (
  access_key_id TEXT PRIMARY KEY, secret_access_key TEXT NOT NULL, decoy_id TEXT NOT NULL DEFAULT '', created_at INTEGER NOT NULL
);
CREATE TABLE IF NOT EXISTS settings (key TEXT PRIMARY KEY, value TEXT NOT NULL);
`

// Open opens (and migrates) the database at path. Use ":memory:" in tests.
func Open(path string) (*Store, error) {
	dsn := path
	if path != ":memory:" {
		dsn = "file:" + path + "?_pragma=busy_timeout(5000)&_pragma=journal_mode(WAL)&_pragma=foreign_keys(on)"
	}
	db, err := sql.Open("sqlite", dsn)
	if err != nil {
		return nil, err
	}
	db.SetMaxOpenConns(1)
	if _, err := db.Exec(schema); err != nil {
		db.Close()
		return nil, fmt.Errorf("migrate: %w", err)
	}
	if err := addColumns(db); err != nil {
		db.Close()
		return nil, fmt.Errorf("migrate: %w", err)
	}
	return &Store{db: db}, nil
}

// addedColumns are columns added after a table was first released. CREATE TABLE IF NOT EXISTS leaves
// an existing table alone, so databases written by an older version get them here.
var addedColumns = []struct{ table, column, def string }{
	{"incidents", "attribution", "TEXT NOT NULL DEFAULT '{}'"}, // v0.3: agent self-reports
}

func addColumns(db *sql.DB) error {
	for _, c := range addedColumns {
		rows, err := db.Query(`SELECT name FROM pragma_table_info(?)`, c.table)
		if err != nil {
			return err
		}
		have := false
		for rows.Next() {
			var name string
			if err := rows.Scan(&name); err != nil {
				rows.Close()
				return err
			}
			have = have || name == c.column
		}
		rows.Close()
		if err := rows.Err(); err != nil {
			return err
		}
		if have {
			continue
		}
		if _, err := db.Exec(`ALTER TABLE ` + c.table + ` ADD COLUMN ` + c.column + ` ` + c.def); err != nil {
			return fmt.Errorf("add %s.%s: %w", c.table, c.column, err)
		}
	}
	return nil
}

// Close closes the database.
func (s *Store) Close() error { return s.db.Close() }

func ts(t time.Time) int64 { return t.UnixNano() }

func fromTS(v int64) time.Time { return time.Unix(0, v).UTC() }

func nullTS(t *time.Time) any {
	if t == nil {
		return nil
	}
	return t.UnixNano()
}

func toJSON(v any) string {
	b, _ := json.Marshal(v)
	return string(b)
}

// Setting returns a stored setting or "".
func (s *Store) Setting(key string) string {
	var v string
	_ = s.db.QueryRow(`SELECT value FROM settings WHERE key=?`, key).Scan(&v)
	return v
}

// SetSetting stores a setting.
func (s *Store) SetSetting(key, value string) error {
	_, err := s.db.Exec(`INSERT INTO settings(key,value) VALUES(?,?) ON CONFLICT(key) DO UPDATE SET value=excluded.value`, key, value)
	return err
}

// SaveDecoy inserts or replaces a decoy and its tokens.
func (s *Store) SaveDecoy(d *model.Decoy) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	tx, err := s.db.Begin()
	if err != nil {
		return err
	}
	defer tx.Rollback()
	if d.CreatedDirs == nil {
		d.CreatedDirs = []string{}
	}
	_, err = tx.Exec(`INSERT INTO decoys(id,type,pack_id,location,host,root,file,mode,inserted,created_dirs,parent_id,status,meta,created_at,removed_at,last_tripped_at)
		VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)
		ON CONFLICT(id) DO UPDATE SET type=excluded.type,pack_id=excluded.pack_id,location=excluded.location,host=excluded.host,
		root=excluded.root,file=excluded.file,mode=excluded.mode,inserted=excluded.inserted,created_dirs=excluded.created_dirs,
		parent_id=excluded.parent_id,status=excluded.status,meta=excluded.meta,removed_at=excluded.removed_at`,
		d.ID, d.Type, d.PackID, d.Location, d.Host, d.Root, d.File, d.Mode, d.Inserted, toJSON(d.CreatedDirs), d.ParentID,
		d.Status, toJSON(d.Meta), ts(d.CreatedAt), nullTS(d.RemovedAt), nullTS(d.LastTrippedAt))
	if err != nil {
		return err
	}
	if _, err := tx.Exec(`DELETE FROM tokens WHERE decoy_id=?`, d.ID); err != nil {
		return err
	}
	for _, t := range d.Tokens {
		if _, err := tx.Exec(`INSERT INTO tokens(value,decoy_id,kind) VALUES(?,?,?)`, t.Value, d.ID, t.Kind); err != nil {
			return fmt.Errorf("token %s: %w", t.Kind, err)
		}
	}
	return tx.Commit()
}

const decoyCols = `id,type,pack_id,location,host,root,file,mode,inserted,created_dirs,parent_id,status,meta,created_at,removed_at,last_tripped_at`

func scanDecoy(sc interface{ Scan(...any) error }) (*model.Decoy, error) {
	var d model.Decoy
	var dirs, meta string
	var created int64
	var removed, tripped sql.NullInt64
	if err := sc.Scan(&d.ID, &d.Type, &d.PackID, &d.Location, &d.Host, &d.Root, &d.File, &d.Mode, &d.Inserted, &dirs,
		&d.ParentID, &d.Status, &meta, &created, &removed, &tripped); err != nil {
		return nil, err
	}
	_ = json.Unmarshal([]byte(dirs), &d.CreatedDirs)
	_ = json.Unmarshal([]byte(meta), &d.Meta)
	d.CreatedAt = fromTS(created)
	if removed.Valid {
		t := fromTS(removed.Int64)
		d.RemovedAt = &t
	}
	if tripped.Valid {
		t := fromTS(tripped.Int64)
		d.LastTrippedAt = &t
	}
	return &d, nil
}

// GetDecoy returns one decoy with its tokens.
func (s *Store) GetDecoy(id string) (*model.Decoy, error) {
	d, err := scanDecoy(s.db.QueryRow(`SELECT `+decoyCols+` FROM decoys WHERE id=?`, id))
	if errors.Is(err, sql.ErrNoRows) {
		return nil, ErrNotFound
	}
	if err != nil {
		return nil, err
	}
	rows, err := s.db.Query(`SELECT value,kind FROM tokens WHERE decoy_id=?`, id)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	for rows.Next() {
		t := model.Token{DecoyID: id}
		if err := rows.Scan(&t.Value, &t.Kind); err != nil {
			return nil, err
		}
		d.Tokens = append(d.Tokens, t)
	}
	return d, rows.Err()
}

// DecoyFilter narrows ListDecoys.
type DecoyFilter struct {
	Statuses []string
	Host     string
}

// ListDecoys returns decoys (without tokens), newest first.
func (s *Store) ListDecoys(f DecoyFilter) ([]*model.Decoy, error) {
	q := `SELECT ` + decoyCols + ` FROM decoys WHERE 1=1`
	var args []any
	if len(f.Statuses) > 0 {
		q += ` AND status IN (` + strings.TrimSuffix(strings.Repeat("?,", len(f.Statuses)), ",") + `)`
		for _, st := range f.Statuses {
			args = append(args, st)
		}
	}
	if f.Host != "" {
		q += ` AND host=?`
		args = append(args, f.Host)
	}
	rows, err := s.db.Query(q+` ORDER BY created_at DESC`, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []*model.Decoy
	for rows.Next() {
		d, err := scanDecoy(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, d)
	}
	return out, rows.Err()
}

// SetDecoyStatus updates a decoy's status (and removed_at for removals).
func (s *Store) SetDecoyStatus(id, status string, at time.Time) error {
	var removed any
	if status == model.StatusRemoved {
		removed = ts(at)
	}
	res, err := s.db.Exec(`UPDATE decoys SET status=?, removed_at=? WHERE id=?`, status, removed, id)
	if err != nil {
		return err
	}
	if n, _ := res.RowsAffected(); n == 0 {
		return ErrNotFound
	}
	return nil
}

// TouchDecoy records the last time a decoy was tripped.
func (s *Store) TouchDecoy(id string, at time.Time) error {
	_, err := s.db.Exec(`UPDATE decoys SET last_tripped_at=? WHERE id=?`, ts(at), id)
	return err
}

// DeletePlannedBefore drops reserved-but-never-planted decoys (and frees their AWS keys).
func (s *Store) DeletePlannedBefore(before time.Time) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	_, err := s.db.Exec(`UPDATE aws_keys SET decoy_id='' WHERE decoy_id IN (SELECT id FROM decoys WHERE status=? AND created_at<?)`, model.StatusPlanned, ts(before))
	if err != nil {
		return err
	}
	if _, err := s.db.Exec(`DELETE FROM tokens WHERE decoy_id IN (SELECT id FROM decoys WHERE status=? AND created_at<?)`, model.StatusPlanned, ts(before)); err != nil {
		return err
	}
	_, err = s.db.Exec(`DELETE FROM decoys WHERE status=? AND created_at<?`, model.StatusPlanned, ts(before))
	return err
}

// LiveTokens returns every token of a planted decoy. Removed decoys stay armed: a copied decoy used
// after removal still means someone read it.
func (s *Store) LiveTokens() ([]model.Token, error) {
	rows, err := s.db.Query(`SELECT t.value,t.decoy_id,t.kind FROM tokens t JOIN decoys d ON d.id=t.decoy_id WHERE d.status<>?`, model.StatusPlanned)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []model.Token
	for rows.Next() {
		var t model.Token
		if err := rows.Scan(&t.Value, &t.DecoyID, &t.Kind); err != nil {
			return nil, err
		}
		out = append(out, t)
	}
	return out, rows.Err()
}

// InsertEvent stores an event and sets its ID.
func (s *Store) InsertEvent(e *model.Event) error {
	res, err := s.db.Exec(`INSERT INTO events(incident_id,decoy_id,decoy_type,kind,protocol,source_ip,user_agent,method,path,headers,detail,ts)
		VALUES(?,?,?,?,?,?,?,?,?,?,?,?)`, e.IncidentID, e.DecoyID, e.DecoyType, e.Kind, e.Protocol, e.SourceIP, e.UserAgent,
		e.Method, e.Path, toJSON(e.Headers), toJSON(e.Detail), ts(e.Time))
	if err != nil {
		return err
	}
	e.ID, _ = res.LastInsertId()
	return nil
}

// AttachProbes moves earlier unattributed events from ip (since a time) into an incident.
func (s *Store) AttachProbes(ip string, since time.Time, incidentID string) error {
	_, err := s.db.Exec(`UPDATE events SET incident_id=? WHERE incident_id='' AND source_ip=? AND ts>=?`, incidentID, ip, ts(since))
	return err
}

const eventCols = `id,incident_id,decoy_id,decoy_type,kind,protocol,source_ip,user_agent,method,path,headers,detail,ts`

func scanEvents(rows *sql.Rows) ([]model.Event, error) {
	defer rows.Close()
	var out []model.Event
	for rows.Next() {
		var e model.Event
		var h, d string
		var t int64
		if err := rows.Scan(&e.ID, &e.IncidentID, &e.DecoyID, &e.DecoyType, &e.Kind, &e.Protocol, &e.SourceIP, &e.UserAgent,
			&e.Method, &e.Path, &h, &d, &t); err != nil {
			return nil, err
		}
		_ = json.Unmarshal([]byte(h), &e.Headers)
		_ = json.Unmarshal([]byte(d), &e.Detail)
		e.Time = fromTS(t)
		out = append(out, e)
	}
	return out, rows.Err()
}

// IncidentEvents returns an incident's events in time order.
func (s *Store) IncidentEvents(id string) ([]model.Event, error) {
	rows, err := s.db.Query(`SELECT `+eventCols+` FROM events WHERE incident_id=? ORDER BY ts, id`, id)
	if err != nil {
		return nil, err
	}
	return scanEvents(rows)
}

// IncidentEventsHead returns an incident's first n events in time order (enough to classify it
// without loading a flood).
func (s *Store) IncidentEventsHead(id string, n int) ([]model.Event, error) {
	rows, err := s.db.Query(`SELECT `+eventCols+` FROM events WHERE incident_id=? ORDER BY ts, id LIMIT ?`, id, n)
	if err != nil {
		return nil, err
	}
	return scanEvents(rows)
}

// IncidentStats counts an incident's events and the requests and seconds absorbed by the tarpit.
func (s *Store) IncidentStats(id string) (events, tarpitRequests int, tarpitSeconds float64, err error) {
	var ms sql.NullFloat64
	var tr sql.NullInt64
	err = s.db.QueryRow(`SELECT COUNT(*), SUM(kind='tarpit'), SUM(CASE WHEN kind='tarpit' THEN json_extract(detail,'$.delay_ms') END)
		FROM events WHERE incident_id=?`, id).Scan(&events, &tr, &ms)
	return events, int(tr.Int64), ms.Float64 / 1000, err
}

// RecentEvents returns the latest events, newest first.
func (s *Store) RecentEvents(limit int) ([]model.Event, error) {
	rows, err := s.db.Query(`SELECT `+eventCols+` FROM events ORDER BY ts DESC, id DESC LIMIT ?`, limit)
	if err != nil {
		return nil, err
	}
	return scanEvents(rows)
}

const incidentCols = `id,source_ip,asn,user_agent,first_seen,last_seen,event_count,decoy_ids,verdict,tarpit_requests,tarpit_seconds,internal,test,alert_state,attribution`

func scanIncident(sc interface{ Scan(...any) error }) (*model.Incident, error) {
	var in model.Incident
	var first, last int64
	var decoys, verdict, alert, attribution string
	var internal, test int
	if err := sc.Scan(&in.ID, &in.SourceIP, &in.ASN, &in.UserAgent, &first, &last, &in.EventCount, &decoys, &verdict,
		&in.TarpitRequests, &in.TarpitSeconds, &internal, &test, &alert, &attribution); err != nil {
		return nil, err
	}
	_ = json.Unmarshal([]byte(attribution), &in.Attribution)
	in.FirstSeen, in.LastSeen = fromTS(first), fromTS(last)
	_ = json.Unmarshal([]byte(decoys), &in.DecoyIDs)
	_ = json.Unmarshal([]byte(verdict), &in.Verdict)
	_ = json.Unmarshal([]byte(alert), &in.AlertState)
	in.Internal, in.Test = internal == 1, test == 1
	return &in, nil
}

// SaveIncident inserts or updates an incident.
func (s *Store) SaveIncident(in *model.Incident) error {
	b2i := func(b bool) int {
		if b {
			return 1
		}
		return 0
	}
	if in.DecoyIDs == nil {
		in.DecoyIDs = []string{}
	}
	attribution := "{}"
	if len(in.Attribution) > 0 {
		attribution = toJSON(in.Attribution)
	}
	_, err := s.db.Exec(`INSERT INTO incidents(`+incidentCols+`) VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)
		ON CONFLICT(id) DO UPDATE SET asn=excluded.asn,user_agent=excluded.user_agent,last_seen=excluded.last_seen,
		event_count=excluded.event_count,decoy_ids=excluded.decoy_ids,verdict=excluded.verdict,tarpit_requests=excluded.tarpit_requests,
		tarpit_seconds=excluded.tarpit_seconds,internal=excluded.internal,alert_state=excluded.alert_state,attribution=excluded.attribution`,
		in.ID, in.SourceIP, in.ASN, in.UserAgent, ts(in.FirstSeen), ts(in.LastSeen), in.EventCount, toJSON(in.DecoyIDs),
		toJSON(in.Verdict), in.TarpitRequests, in.TarpitSeconds, b2i(in.Internal), b2i(in.Test), toJSON(in.AlertState), attribution)
	return err
}

// SetAlertState stores alert message references for one incident.
func (s *Store) SetAlertState(id string, state map[string]string) error {
	_, err := s.db.Exec(`UPDATE incidents SET alert_state=? WHERE id=?`, toJSON(state), id)
	return err
}

// GetIncident returns one incident.
func (s *Store) GetIncident(id string) (*model.Incident, error) {
	in, err := scanIncident(s.db.QueryRow(`SELECT `+incidentCols+` FROM incidents WHERE id=?`, id))
	if errors.Is(err, sql.ErrNoRows) {
		return nil, ErrNotFound
	}
	return in, err
}

// OpenIncident returns the latest non-test incident from ip still inside the window, or nil.
func (s *Store) OpenIncident(ip string, since time.Time) (*model.Incident, error) {
	in, err := scanIncident(s.db.QueryRow(`SELECT `+incidentCols+` FROM incidents WHERE source_ip=? AND test=0 AND last_seen>=? ORDER BY last_seen DESC LIMIT 1`, ip, ts(since)))
	if errors.Is(err, sql.ErrNoRows) {
		return nil, nil
	}
	return in, err
}

// ListIncidents returns incidents, most recent activity first.
func (s *Store) ListIncidents(limit int) ([]*model.Incident, error) {
	rows, err := s.db.Query(`SELECT `+incidentCols+` FROM incidents ORDER BY last_seen DESC LIMIT ?`, limit)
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

// CountIncidentsSince counts non-test incidents since t.
func (s *Store) CountIncidentsSince(t time.Time) int {
	var n int
	_ = s.db.QueryRow(`SELECT COUNT(*) FROM incidents WHERE test=0 AND last_seen>=?`, ts(t)).Scan(&n)
	return n
}

// AWSKey is a canary access key from the isolated account.
type AWSKey struct {
	AccessKeyID     string `json:"access_key_id"`
	SecretAccessKey string `json:"secret_access_key,omitempty"`
	DecoyID         string `json:"decoy_id"`
}

// AddAWSKey registers a canary key in the pool (idempotent).
func (s *Store) AddAWSKey(k AWSKey) error {
	_, err := s.db.Exec(`INSERT INTO aws_keys(access_key_id,secret_access_key,decoy_id,created_at) VALUES(?,?,'',?)
		ON CONFLICT(access_key_id) DO UPDATE SET secret_access_key=excluded.secret_access_key`, k.AccessKeyID, k.SecretAccessKey, ts(time.Now()))
	return err
}

// AllocateAWSKey hands out an unused key for a decoy. ErrNotFound when the pool is empty.
func (s *Store) AllocateAWSKey(decoyID string) (*AWSKey, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	var k AWSKey
	err := s.db.QueryRow(`SELECT access_key_id,secret_access_key FROM aws_keys WHERE decoy_id='' ORDER BY created_at LIMIT 1`).Scan(&k.AccessKeyID, &k.SecretAccessKey)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, ErrNotFound
	}
	if err != nil {
		return nil, err
	}
	if _, err := s.db.Exec(`UPDATE aws_keys SET decoy_id=? WHERE access_key_id=?`, decoyID, k.AccessKeyID); err != nil {
		return nil, err
	}
	k.DecoyID = decoyID
	return &k, nil
}

// ListAWSKeys lists the pool without secrets.
func (s *Store) ListAWSKeys() ([]AWSKey, error) {
	rows, err := s.db.Query(`SELECT access_key_id,decoy_id FROM aws_keys ORDER BY created_at`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []AWSKey
	for rows.Next() {
		var k AWSKey
		if err := rows.Scan(&k.AccessKeyID, &k.DecoyID); err != nil {
			return nil, err
		}
		out = append(out, k)
	}
	return out, rows.Err()
}

// AWSSecrets returns the secret keys of allocated canary keys (for scanner allowlists).
func (s *Store) AWSSecrets() ([]string, error) {
	rows, err := s.db.Query(`SELECT secret_access_key FROM aws_keys WHERE decoy_id<>''`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []string
	for rows.Next() {
		var v string
		if err := rows.Scan(&v); err != nil {
			return nil, err
		}
		out = append(out, v)
	}
	return out, rows.Err()
}

// Purge deletes events and incidents last seen before t (retention).
func (s *Store) Purge(before time.Time) (int64, error) {
	res, err := s.db.Exec(`DELETE FROM events WHERE ts<?`, ts(before))
	if err != nil {
		return 0, err
	}
	n, _ := res.RowsAffected()
	_, err = s.db.Exec(`DELETE FROM incidents WHERE last_seen<?`, ts(before))
	return n, err
}
