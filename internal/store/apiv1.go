package store

import (
	"database/sql"
	"encoding/json"
	"strings"
	"time"

	"github.com/safenow-ai/flytrap/internal/model"
)

// apiSchema adds what the console API and the gateway need: time indexes for the event views and the
// gateway sessions persisted when they touch a decoy or hit a rule.
const apiSchema = `
CREATE INDEX IF NOT EXISTS events_ts ON events(ts);
CREATE INDEX IF NOT EXISTS events_kind_ts ON events(kind, ts);
CREATE INDEX IF NOT EXISTS events_decoy ON events(decoy_id, ts);
CREATE INDEX IF NOT EXISTS incidents_last_seen ON incidents(last_seen);
CREATE TABLE IF NOT EXISTS gateway_sessions (
  id TEXT NOT NULL, incident_id TEXT NOT NULL DEFAULT '', gateway TEXT NOT NULL DEFAULT '',
  source_ip TEXT NOT NULL DEFAULT '', user_agent TEXT NOT NULL DEFAULT '',
  first_seen INTEGER NOT NULL, last_seen INTEGER NOT NULL, requests INTEGER NOT NULL DEFAULT 0,
  decoy_hits INTEGER NOT NULL DEFAULT 0, rule_hits INTEGER NOT NULL DEFAULT 0, action TEXT NOT NULL DEFAULT '',
  stats TEXT NOT NULL DEFAULT '{}',
  PRIMARY KEY (id, incident_id)
);
CREATE INDEX IF NOT EXISTS gateway_sessions_incident ON gateway_sessions(incident_id);
`

// MigrateAPI creates the console API's indexes and the gateway sessions table (idempotent).
func (s *Store) MigrateAPI() error {
	_, err := s.db.Exec(apiSchema)
	return err
}

// EventRow is an event plus the verdict label of its incident.
type EventRow struct {
	model.Event
	Label string
}

// EventQuery filters ListEventsPage. Zero values match everything.
type EventQuery struct {
	From, To     time.Time
	Kinds        []string
	Label        string
	Rule         string
	Decoy        string
	Source       string
	Incident     string
	Q            string
	BeforeTS     int64 // cursor: events strictly older than (BeforeTS, BeforeID)
	BeforeID     int64
	Limit        int
	ExcludeKinds []string
}

const eventColsE = `e.id,e.incident_id,e.decoy_id,e.decoy_type,e.kind,e.protocol,e.source_ip,e.user_agent,e.method,e.path,e.headers,e.detail,e.ts`

func likeArg(q string) string {
	r := strings.NewReplacer(`\`, `\\`, `%`, `\%`, `_`, `\_`)
	return "%" + r.Replace(q) + "%"
}

func inList(col string, vals []string, args *[]any) string {
	ph := strings.TrimSuffix(strings.Repeat("?,", len(vals)), ",")
	for _, v := range vals {
		*args = append(*args, v)
	}
	return col + ` IN (` + ph + `)`
}

// ListEventsPage returns events newest first.
func (s *Store) ListEventsPage(q EventQuery) ([]EventRow, error) {
	where := []string{"1=1"}
	var args []any
	if !q.From.IsZero() {
		where, args = append(where, "e.ts>=?"), append(args, ts(q.From))
	}
	if !q.To.IsZero() {
		where, args = append(where, "e.ts<?"), append(args, ts(q.To))
	}
	if len(q.Kinds) > 0 {
		where = append(where, inList("e.kind", q.Kinds, &args))
	}
	if len(q.ExcludeKinds) > 0 {
		where = append(where, "NOT "+inList("e.kind", q.ExcludeKinds, &args))
	}
	if q.Label != "" {
		where, args = append(where, "json_extract(i.verdict,'$.label')=?"), append(args, q.Label)
	}
	if q.Rule != "" {
		where, args = append(where, "e.kind='rule-hit' AND json_extract(e.detail,'$.rule')=?"), append(args, q.Rule)
	}
	if q.Decoy != "" {
		where, args = append(where, "e.decoy_id=?"), append(args, q.Decoy)
	}
	if q.Source != "" {
		where, args = append(where, "e.source_ip=?"), append(args, q.Source)
	}
	if q.Incident != "" {
		where, args = append(where, "e.incident_id=?"), append(args, q.Incident)
	}
	if q.Q != "" {
		l := likeArg(q.Q)
		where = append(where, `(e.path LIKE ? ESCAPE '\' OR e.user_agent LIKE ? ESCAPE '\' OR e.source_ip LIKE ? ESCAPE '\' OR e.kind LIKE ? ESCAPE '\' OR e.decoy_id LIKE ? ESCAPE '\' OR e.detail LIKE ? ESCAPE '\')`)
		args = append(args, l, l, l, l, l, l)
	}
	if q.BeforeTS != 0 {
		where = append(where, "(e.ts<? OR (e.ts=? AND e.id<?))")
		args = append(args, q.BeforeTS, q.BeforeTS, q.BeforeID)
	}
	if q.Limit <= 0 {
		q.Limit = 50
	}
	args = append(args, q.Limit)
	rows, err := s.db.Query(`SELECT `+eventColsE+`, COALESCE(json_extract(i.verdict,'$.label'),'') FROM events e
		LEFT JOIN incidents i ON i.id=e.incident_id WHERE `+strings.Join(where, " AND ")+` ORDER BY e.ts DESC, e.id DESC LIMIT ?`, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []EventRow
	for rows.Next() {
		var r EventRow
		var h, d string
		var t int64
		if err := rows.Scan(&r.ID, &r.IncidentID, &r.DecoyID, &r.DecoyType, &r.Kind, &r.Protocol, &r.SourceIP, &r.UserAgent,
			&r.Method, &r.Path, &h, &d, &t, &r.Label); err != nil {
			return nil, err
		}
		_ = json.Unmarshal([]byte(h), &r.Headers)
		_ = json.Unmarshal([]byte(d), &r.Detail)
		r.Time = fromTS(t)
		out = append(out, r)
	}
	return out, rows.Err()
}

// TS exposes the store's timestamp encoding (for cursors).
func TS(t time.Time) int64 { return ts(t) }

// IncidentQuery filters ListIncidentsPage.
type IncidentQuery struct {
	Label       string
	Q           string
	IncludeTest bool
	BeforeTS    int64 // cursor on (last_seen, id)
	BeforeID    string
	Limit       int
}

// ListIncidentsPage returns incidents, most recently active first.
func (s *Store) ListIncidentsPage(q IncidentQuery) ([]*model.Incident, error) {
	where := []string{"1=1"}
	var args []any
	if !q.IncludeTest {
		where = append(where, "test=0")
	}
	if q.Label != "" {
		where, args = append(where, "json_extract(verdict,'$.label')=?"), append(args, q.Label)
	}
	if q.Q != "" {
		l := likeArg(q.Q)
		where = append(where, `(id LIKE ? ESCAPE '\' OR source_ip LIKE ? ESCAPE '\' OR user_agent LIKE ? ESCAPE '\' OR attribution LIKE ? ESCAPE '\')`)
		args = append(args, l, l, l, l)
	}
	if q.BeforeTS != 0 {
		where = append(where, "(last_seen<? OR (last_seen=? AND id<?))")
		args = append(args, q.BeforeTS, q.BeforeTS, q.BeforeID)
	}
	if q.Limit <= 0 {
		q.Limit = 50
	}
	args = append(args, q.Limit)
	rows, err := s.db.Query(`SELECT `+incidentCols+` FROM incidents WHERE `+strings.Join(where, " AND ")+
		` ORDER BY last_seen DESC, id DESC LIMIT ?`, args...)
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

// RuleHitCounts counts rule-hit events per incident.
func (s *Store) RuleHitCounts(incidentIDs []string) (map[string]int, error) {
	out := map[string]int{}
	if len(incidentIDs) == 0 {
		return out, nil
	}
	var args []any
	cond := inList("incident_id", incidentIDs, &args)
	rows, err := s.db.Query(`SELECT incident_id, COUNT(*) FROM events WHERE kind='rule-hit' AND `+cond+` GROUP BY incident_id`, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	for rows.Next() {
		var id string
		var n int
		if err := rows.Scan(&id, &n); err != nil {
			return nil, err
		}
		out[id] = n
	}
	return out, rows.Err()
}

// RuleHitSummary is one row of an incident's rule hits.
type RuleHitSummary struct {
	Rule      string    `json:"rule"`
	Name      string    `json:"name"`
	Severity  string    `json:"severity"`
	Action    string    `json:"action"`
	Simulated bool      `json:"simulated"`
	Count     int       `json:"count"`
	FirstSeen time.Time `json:"first_seen"`
	LastSeen  time.Time `json:"last_seen"`
}

// IncidentRuleHits groups an incident's rule hits by rule, action and simulated.
func (s *Store) IncidentRuleHits(id string) ([]RuleHitSummary, error) {
	rows, err := s.db.Query(`SELECT COALESCE(json_extract(detail,'$.rule'),''), COALESCE(MAX(json_extract(detail,'$.name')),''),
		COALESCE(MAX(json_extract(detail,'$.severity')),''), COALESCE(json_extract(detail,'$.action'),''),
		COALESCE(json_extract(detail,'$.simulated'),0), COUNT(*), MIN(ts), MAX(ts)
		FROM events WHERE incident_id=? AND kind='rule-hit' GROUP BY 1,4,5 ORDER BY MIN(ts)`, id)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []RuleHitSummary{}
	for rows.Next() {
		var r RuleHitSummary
		var sim int
		var first, last int64
		if err := rows.Scan(&r.Rule, &r.Name, &r.Severity, &r.Action, &sim, &r.Count, &first, &last); err != nil {
			return nil, err
		}
		r.Simulated, r.FirstSeen, r.LastSeen = sim != 0, fromTS(first), fromTS(last)
		out = append(out, r)
	}
	return out, rows.Err()
}

// DecoyTouch is the number of events and the last one for a decoy.
type DecoyTouch struct {
	Count int
	Last  time.Time
}

// DecoyTouches counts events per decoy.
func (s *Store) DecoyTouches() (map[string]DecoyTouch, error) {
	rows, err := s.db.Query(`SELECT decoy_id, COUNT(*), MAX(ts) FROM events WHERE decoy_id<>'' GROUP BY decoy_id`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := map[string]DecoyTouch{}
	for rows.Next() {
		var id string
		var n int
		var last int64
		if err := rows.Scan(&id, &n, &last); err != nil {
			return nil, err
		}
		out[id] = DecoyTouch{Count: n, Last: fromTS(last)}
	}
	return out, rows.Err()
}

// RuleHitsSince counts rule-hit events per rule ID since t.
func (s *Store) RuleHitsSince(t time.Time) (map[string]int, error) {
	rows, err := s.db.Query(`SELECT COALESCE(json_extract(detail,'$.rule'),''), COUNT(*) FROM events WHERE kind='rule-hit' AND ts>=? GROUP BY 1`, ts(t))
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := map[string]int{}
	for rows.Next() {
		var id string
		var n int
		if err := rows.Scan(&id, &n); err != nil {
			return nil, err
		}
		out[id] = n
	}
	return out, rows.Err()
}

// Totals are the overview counters for a time range.
type Totals struct {
	Events           int `json:"events"`
	Incidents        int `json:"incidents"`
	AIAgentIncidents int `json:"ai_agent_incidents"`
	DecoyTouches     int `json:"decoy_touches"`
	RuleHits         int `json:"rule_hits"`
	Blocked          int `json:"blocked"`
	Misdirected      int `json:"misdirected"`
}

// Bucket is one point of the overview time series.
type Bucket struct {
	T            time.Time `json:"t"`
	Events       int       `json:"events"`
	DecoyTouches int       `json:"decoy_touches"`
	RuleHits     int       `json:"rule_hits"`
	Incidents    int       `json:"incidents"`
}

// TopSource is one row of the top sources.
type TopSource struct {
	SourceIP     string    `json:"source_ip"`
	Events       int       `json:"events"`
	DecoyTouches int       `json:"decoy_touches"`
	Label        string    `json:"label"`
	IncidentID   string    `json:"incident_id"`
	LastSeen     time.Time `json:"last_seen"`
}

// TopRule is one row of the top rules.
type TopRule struct {
	Rule     string `json:"rule"`
	Name     string `json:"name"`
	Severity string `json:"severity"`
	Hits     int    `json:"hits"`
}

// TopDecoy is one row of the top decoys.
type TopDecoy struct {
	DecoyID     string    `json:"decoy_id"`
	Type        string    `json:"type"`
	Location    string    `json:"location"`
	Touches     int       `json:"touches"`
	LastTouched time.Time `json:"last_touched"`
}

// Overview is everything the overview page needs for one range.
type Overview struct {
	Totals     Totals
	Series     []Bucket
	TopSources []TopSource
	TopRules   []TopRule
	TopDecoys  []TopDecoy
}

// BuildOverview aggregates [from, to) into n buckets of width step.
func (s *Store) BuildOverview(from, to time.Time, step time.Duration, n int) (*Overview, error) {
	o := &Overview{Series: make([]Bucket, n), TopSources: []TopSource{}, TopRules: []TopRule{}, TopDecoys: []TopDecoy{}}
	for i := range o.Series {
		o.Series[i].T = from.Add(time.Duration(i) * step).UTC()
	}
	f, t := ts(from), ts(to)
	const notTest = ` AND kind<>'test'`
	var simBlocked, simMis sql.NullInt64
	if err := s.db.QueryRow(`SELECT COUNT(*), COALESCE(SUM(decoy_id<>''),0), COALESCE(SUM(kind='rule-hit'),0),
		SUM(kind='rule-hit' AND json_extract(detail,'$.action')='block' AND COALESCE(json_extract(detail,'$.simulated'),0)=0),
		SUM(kind='rule-hit' AND json_extract(detail,'$.action')='misdirect' AND COALESCE(json_extract(detail,'$.simulated'),0)=0)
		FROM events WHERE ts>=? AND ts<?`+notTest, f, t).Scan(&o.Totals.Events, &o.Totals.DecoyTouches, &o.Totals.RuleHits, &simBlocked, &simMis); err != nil {
		return nil, err
	}
	o.Totals.Blocked, o.Totals.Misdirected = int(simBlocked.Int64), int(simMis.Int64)
	if err := s.db.QueryRow(`SELECT COUNT(*), COALESCE(SUM(json_extract(verdict,'$.label')='ai_agent'),0) FROM incidents
		WHERE test=0 AND last_seen>=? AND first_seen<?`, f, t).Scan(&o.Totals.Incidents, &o.Totals.AIAgentIncidents); err != nil {
		return nil, err
	}
	stepNS := int64(step)
	rows, err := s.db.Query(`SELECT (ts-?)/?, COUNT(*), COALESCE(SUM(decoy_id<>''),0), COALESCE(SUM(kind='rule-hit'),0)
		FROM events WHERE ts>=? AND ts<?`+notTest+` GROUP BY 1`, f, stepNS, f, t)
	if err != nil {
		return nil, err
	}
	for rows.Next() {
		var b int64
		var ev, dt, rh int
		if err := rows.Scan(&b, &ev, &dt, &rh); err != nil {
			rows.Close()
			return nil, err
		}
		if b >= 0 && int(b) < n {
			o.Series[b].Events, o.Series[b].DecoyTouches, o.Series[b].RuleHits = ev, dt, rh
		}
	}
	rows.Close()
	rows, err = s.db.Query(`SELECT (first_seen-?)/?, COUNT(*) FROM incidents WHERE test=0 AND first_seen>=? AND first_seen<? GROUP BY 1`, f, stepNS, f, t)
	if err != nil {
		return nil, err
	}
	for rows.Next() {
		var b int64
		var c int
		if err := rows.Scan(&b, &c); err != nil {
			rows.Close()
			return nil, err
		}
		if b >= 0 && int(b) < n {
			o.Series[b].Incidents = c
		}
	}
	rows.Close()

	rows, err = s.db.Query(`SELECT source_ip, COUNT(*), COALESCE(SUM(decoy_id<>''),0), MAX(ts) FROM events WHERE ts>=? AND ts<?`+notTest+`
		GROUP BY source_ip ORDER BY 2 DESC, 1 LIMIT 10`, f, t)
	if err != nil {
		return nil, err
	}
	for rows.Next() {
		var r TopSource
		var last int64
		if err := rows.Scan(&r.SourceIP, &r.Events, &r.DecoyTouches, &last); err != nil {
			rows.Close()
			return nil, err
		}
		r.LastSeen = fromTS(last)
		o.TopSources = append(o.TopSources, r)
	}
	rows.Close()
	for i := range o.TopSources {
		_ = s.db.QueryRow(`SELECT id, COALESCE(json_extract(verdict,'$.label'),'') FROM incidents WHERE source_ip=? AND test=0
			ORDER BY last_seen DESC LIMIT 1`, o.TopSources[i].SourceIP).Scan(&o.TopSources[i].IncidentID, &o.TopSources[i].Label)
	}

	rows, err = s.db.Query(`SELECT COALESCE(json_extract(detail,'$.rule'),''), COALESCE(MAX(json_extract(detail,'$.name')),''),
		COALESCE(MAX(json_extract(detail,'$.severity')),''), COUNT(*) FROM events WHERE kind='rule-hit' AND ts>=? AND ts<?
		GROUP BY 1 ORDER BY 4 DESC, 1 LIMIT 10`, f, t)
	if err != nil {
		return nil, err
	}
	for rows.Next() {
		var r TopRule
		if err := rows.Scan(&r.Rule, &r.Name, &r.Severity, &r.Hits); err != nil {
			rows.Close()
			return nil, err
		}
		o.TopRules = append(o.TopRules, r)
	}
	rows.Close()

	rows, err = s.db.Query(`SELECT e.decoy_id, COALESCE(MAX(d.type),''), COALESCE(MAX(d.location),''), COUNT(*), MAX(e.ts)
		FROM events e LEFT JOIN decoys d ON d.id=e.decoy_id WHERE e.decoy_id<>'' AND e.ts>=? AND e.ts<? AND e.kind<>'test'
		GROUP BY e.decoy_id ORDER BY 4 DESC, 1 LIMIT 10`, f, t)
	if err != nil {
		return nil, err
	}
	for rows.Next() {
		var r TopDecoy
		var last int64
		if err := rows.Scan(&r.DecoyID, &r.Type, &r.Location, &r.Touches, &last); err != nil {
			rows.Close()
			return nil, err
		}
		r.LastTouched = fromTS(last)
		o.TopDecoys = append(o.TopDecoys, r)
	}
	rows.Close()
	return o, rows.Err()
}

// GatewaySession is a gateway session persisted because it touched a decoy or hit a rule.
type GatewaySession struct {
	ID         string         `json:"id"`
	IncidentID string         `json:"incident_id"`
	Gateway    string         `json:"gateway"`
	SourceIP   string         `json:"source_ip"`
	UserAgent  string         `json:"user_agent"`
	FirstSeen  time.Time      `json:"first_seen"`
	LastSeen   time.Time      `json:"last_seen"`
	Requests   int            `json:"requests"`
	DecoyHits  int            `json:"decoy_hits"`
	RuleHits   int            `json:"rule_hits"`
	Action     string         `json:"action"`
	Stats      map[string]any `json:"-"`
}

// SaveGatewaySession inserts or updates a session (one row per session and incident).
func (s *Store) SaveGatewaySession(g GatewaySession) error {
	_, err := s.db.Exec(`INSERT INTO gateway_sessions(id,incident_id,gateway,source_ip,user_agent,first_seen,last_seen,requests,decoy_hits,rule_hits,action,stats)
		VALUES(?,?,?,?,?,?,?,?,?,?,?,?) ON CONFLICT(id,incident_id) DO UPDATE SET gateway=excluded.gateway,
		last_seen=MAX(last_seen,excluded.last_seen),requests=MAX(requests,excluded.requests),decoy_hits=MAX(decoy_hits,excluded.decoy_hits),
		rule_hits=MAX(rule_hits,excluded.rule_hits),action=excluded.action,stats=excluded.stats`,
		g.ID, g.IncidentID, g.Gateway, g.SourceIP, g.UserAgent, ts(g.FirstSeen), ts(g.LastSeen), g.Requests, g.DecoyHits, g.RuleHits,
		g.Action, toJSON(g.Stats))
	return err
}

// IncidentGatewaySessions lists the gateway sessions linked to an incident.
func (s *Store) IncidentGatewaySessions(id string) ([]GatewaySession, error) {
	rows, err := s.db.Query(`SELECT id,incident_id,gateway,source_ip,user_agent,first_seen,last_seen,requests,decoy_hits,rule_hits,action
		FROM gateway_sessions WHERE incident_id=? ORDER BY first_seen`, id)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []GatewaySession{}
	for rows.Next() {
		var g GatewaySession
		var first, last int64
		if err := rows.Scan(&g.ID, &g.IncidentID, &g.Gateway, &g.SourceIP, &g.UserAgent, &first, &last, &g.Requests, &g.DecoyHits,
			&g.RuleHits, &g.Action); err != nil {
			return nil, err
		}
		g.FirstSeen, g.LastSeen = fromTS(first), fromTS(last)
		out = append(out, g)
	}
	return out, rows.Err()
}

// PurgeGatewaySessions deletes sessions last seen before t (retention).
func (s *Store) PurgeGatewaySessions(before time.Time) error {
	_, err := s.db.Exec(`DELETE FROM gateway_sessions WHERE last_seen<?`, ts(before))
	return err
}
