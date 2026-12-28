package fleet

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"math/rand/v2"
	"net/http"
	"os"
	"runtime"
	"sync"
	"time"

	"github.com/safenow-ai/flytrap/internal/config"
	"github.com/safenow-ai/flytrap/internal/rules"
	"github.com/safenow-ai/flytrap/internal/trap"
	"github.com/safenow-ai/flytrap/internal/version"
)

// Source is the trap server as the connector sees it (*trap.Server implements it).
type Source interface {
	SyncEvents(after int64, limit int) ([]trap.SyncEvent, error)
	MaxEventID() (int64, error)
	SyncIncidents(since time.Time, limit int) ([]trap.SyncIncident, error)
	DecoysHash() (string, error)
	SyncDecoys() ([]trap.SyncDecoy, error)
	SyncRules(withHits bool) (*trap.SyncRules, error)
	SyncGateway() any
	FireTest(ip string) (trap.TestResult, error)
	FeedUpdate(ctx context.Context) (trap.FeedStatus, error)
	FeedRollback(ctx context.Context) (trap.FeedStatus, error)
	StartedAt() time.Time
	PublicURL() string
}

var _ Source = (*trap.Server)(nil)

// Connector syncs one Flytrap with a management server. Create it with New, call
// ApplyStoredPolicy before the trap starts serving, then run Run in its own goroutine.
type Connector struct {
	Home     string
	Config   config.Fleet
	Source   Source
	Engine   Engine // may be nil (no rules engine)
	HTTP     *http.Client
	Hostname string
	Logf     func(format string, args ...any)

	// Timing; zero values use the defaults (tests shorten them).
	MinBackoff time.Duration // first retry after a failure (default 5 s)
	MaxBackoff time.Duration // cap (default 5 min)
	WatchEvery time.Duration // how often new or removed credentials are noticed (default 15 s)
	RulesEvery time.Duration // rules are sent at least this often (default 5 min)

	mu            sync.Mutex
	st            State
	res           Resolved
	sig           string // credentials file signature when res was resolved
	policy        *Policy
	lastRulesHash string
	lastRulesSent time.Time
	failures      int
	lastLogged    string
}

// New returns a connector for cfg's fleet settings. It reads the saved state.
func New(home string, cfg config.Fleet, src Source, eng Engine, hostname string) *Connector {
	c := &Connector{Home: home, Config: cfg, Source: src, Engine: eng, HTTP: NewHTTPClient(), Hostname: hostname}
	c.st = loadState(home)
	return c
}

func (c *Connector) logf(format string, args ...any) {
	if c.Logf != nil {
		c.Logf(format, args...)
	}
}

func (c *Connector) defaults() {
	if c.MinBackoff <= 0 {
		c.MinBackoff = 5 * time.Second
	}
	if c.MaxBackoff <= 0 {
		c.MaxBackoff = 5 * time.Minute
	}
	if c.WatchEvery <= 0 {
		c.WatchEvery = 15 * time.Second
	}
	if c.RulesEvery <= 0 {
		c.RulesEvery = 5 * time.Minute
	}
	if c.HTTP == nil {
		c.HTTP = NewHTTPClient()
	}
}

// Configured reports whether the fleet settings or saved credentials make this Flytrap a sensor.
func (c *Connector) Configured() (Resolved, error) {
	return Resolve(c.Home, c.Config, c.Hostname)
}

// ApplyStoredPolicy applies the last policy the server sent (when the fleet is configured), so it
// is in force before the first sync and while the server is unreachable.
func (c *Connector) ApplyStoredPolicy() []PolicyError {
	r, err := c.Configured()
	if err != nil || r.Source == "" {
		return nil
	}
	p := loadPolicy(c.Home)
	if p == nil {
		return nil
	}
	errs := apply(p, c.Home, c.Engine)
	c.mu.Lock()
	c.policy = p
	c.st.PolicyVersion, c.st.PolicyErrors = p.Version, errs
	c.mu.Unlock()
	return errs
}

// credSig identifies the credentials file's current content (or absence).
func (c *Connector) credSig() string {
	fi, err := os.Stat(credentialsPath(c.Home))
	if err != nil {
		return ""
	}
	return fmt.Sprintf("%d:%d", fi.Size(), fi.ModTime().UnixNano())
}

// Run syncs until ctx ends. It never returns early: when the fleet is not configured it waits for
// credentials (`flytrap connect`), when the server refuses the token it stops syncing until the
// credentials change, and on any other failure it backs off and retries.
func (c *Connector) Run(ctx context.Context) {
	c.defaults()
	for ctx.Err() == nil {
		wait := c.step(ctx)
		if wait > 0 {
			c.sleep(ctx, wait)
		}
	}
}

// step does one unit of work and says how long to wait before the next.
func (c *Connector) step(ctx context.Context) time.Duration {
	sig := c.credSig()
	r, err := c.Configured()
	if err != nil {
		c.fail(fmt.Errorf("fleet: %w", err))
		return c.WatchEvery
	}
	c.mu.Lock()
	prev, prevSig := c.res, c.sig
	c.mu.Unlock()
	if r.Source == "" {
		if prev.Source != "" {
			c.logf("fleet: disconnected (no credentials); management server policy removed")
			c.dropPolicy()
			c.mu.Lock()
			c.st = State{}
			c.mu.Unlock()
		}
		c.setResolved(Resolved{}, sig)
		return c.WatchEvery
	}
	if c.stopped() && sig == prevSig && prev.Source != "" {
		return c.WatchEvery // the server refused the token: wait for new credentials
	}
	if r.Source == "enroll" {
		creds, resp, err := Enroll(ctx, c.HTTP, r.Creds.URL, r.Enroll, r.Creds.Name, c.Hostname)
		if err != nil && ctx.Err() != nil {
			return 0
		}
		if err != nil {
			if Unauthorized(err) {
				c.setResolved(r, sig)
				c.stop("the management server refused the enrollment token (fleet.enroll_token): " + err.Error())
				return c.WatchEvery
			}
			c.fail(err)
			return c.backoff(err)
		}
		if err := SaveCredentials(c.Home, creds); err != nil {
			c.fail(fmt.Errorf("fleet: saving credentials: %w", err))
			return c.backoff(err)
		}
		c.logf("fleet: enrolled at %s as %s (sensor %s)", creds.URL, creds.Name, creds.SensorID)
		if resp.IntervalS > 0 {
			c.mu.Lock()
			c.st.IntervalS = resp.IntervalS
			c.mu.Unlock()
		}
		return 0 // resolve again: now with saved credentials
	}
	if prev.Source == "" || prev.Creds != r.Creds {
		c.switchTo(r)
	}
	c.setResolved(r, sig)
	more, err := c.SyncOnce(ctx)
	if err != nil && ctx.Err() != nil {
		return 0 // shutting down: not a failure
	}
	if err != nil {
		if Unauthorized(err) {
			c.stop("the management server refused the sensor token (revoked or wrong): syncing stopped; " +
				"detection keeps running with the last policy. Run `flytrap connect` again to re-enroll")
			return c.WatchEvery
		}
		c.fail(err)
		return c.backoff(err)
	}
	if more {
		return 0
	}
	return c.interval()
}

func (c *Connector) setResolved(r Resolved, sig string) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if sig != c.sig || r.Creds != c.res.Creds {
		c.st.Stopped = "" // new credentials: try again
	}
	c.res, c.sig = r, sig
}

// switchTo starts syncing as r. Cursors and the policy belong to one server and sensor: when
// either changes they start over.
func (c *Connector) switchTo(r Resolved) {
	c.mu.Lock()
	same := c.st.URL == r.Creds.URL && (c.st.SensorID == r.Creds.SensorID || c.st.SensorID == "" || r.Creds.SensorID == "")
	fresh := c.st.URL == ""
	if !same {
		c.st = State{IntervalS: c.st.IntervalS}
	}
	c.st.URL = r.Creds.URL
	if r.Creds.SensorID != "" {
		c.st.SensorID = r.Creds.SensorID
	}
	c.lastRulesHash, c.lastRulesSent = "", time.Time{}
	c.failures = 0
	c.mu.Unlock()
	if !same && !fresh {
		c.logf("fleet: now syncing with %s (cursors reset)", r.Creds.URL)
		c.dropPolicy()
	} else {
		c.logf("fleet: syncing with %s as %s", r.Creds.URL, r.Creds.Name)
	}
}

// dropPolicy removes the fleet layer: overrides, custom rules and global mode stop applying.
func (c *Connector) dropPolicy() {
	c.mu.Lock()
	had := c.policy != nil
	c.policy = nil
	c.st.PolicyVersion, c.st.PolicyErrors = 0, nil
	c.mu.Unlock()
	_ = os.Remove(policyPath(c.Home))
	_ = os.RemoveAll(RulesDir(c.Home))
	if had && c.Engine != nil {
		_ = c.Engine.SetLayer(rules.Layer{})
	}
}

func (c *Connector) stopped() bool {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.st.Stopped != ""
}

func (c *Connector) stop(why string) {
	c.mu.Lock()
	first := c.st.Stopped == ""
	now := time.Now().UTC()
	c.st.Stopped, c.st.LastError, c.st.LastErrorAt = why, why, &now
	c.mu.Unlock()
	if first {
		c.logf("fleet: %s", why)
	}
	c.save()
}

func (c *Connector) fail(err error) {
	c.mu.Lock()
	c.failures++
	now := time.Now().UTC()
	msg := err.Error()
	c.st.LastError, c.st.LastErrorAt, c.st.LastAttempt = msg, &now, &now
	logIt := msg != c.lastLogged
	c.lastLogged = msg
	c.mu.Unlock()
	if logIt {
		c.logf("fleet: sync failed: %v (retrying with backoff)", err)
	}
	c.save()
}

// backoff is exponential with jitter, capped at MaxBackoff; a Retry-After header is honoured up to
// the cap.
func (c *Connector) backoff(err error) time.Duration {
	c.mu.Lock()
	n := c.failures
	c.mu.Unlock()
	d := c.MinBackoff
	for i := 1; i < n && d < c.MaxBackoff; i++ {
		d *= 2
	}
	d = min(d, c.MaxBackoff)
	d = d/2 + rand.N(d/2+1) // jitter: between half and all of it
	var he *HTTPError
	if errors.As(err, &he) && he.RetryAfter > d {
		d = min(he.RetryAfter, c.MaxBackoff)
	}
	return d
}

func (c *Connector) interval() time.Duration {
	c.mu.Lock()
	s := c.st.IntervalS
	c.mu.Unlock()
	if s > 0 {
		return min(max(time.Duration(s)*time.Second, 5*time.Second), time.Hour)
	}
	if c.Config.Interval.Duration > 0 {
		return c.Config.Interval.Duration
	}
	return 15 * time.Second
}

// sleep waits d, waking early when the credentials file changes (connect or disconnect while
// running).
func (c *Connector) sleep(ctx context.Context, d time.Duration) {
	deadline := time.Now().Add(d)
	for {
		left := time.Until(deadline)
		if left <= 0 {
			return
		}
		t := time.NewTimer(min(left, c.WatchEvery))
		select {
		case <-ctx.Done():
			t.Stop()
			return
		case <-t.C:
		}
		c.mu.Lock()
		changed := c.credSig() != c.sig
		c.mu.Unlock()
		if changed {
			return
		}
	}
}

func (c *Connector) save() {
	c.mu.Lock()
	st := c.st
	c.mu.Unlock()
	if err := writeJSON(statePath(c.Home), st); err != nil {
		c.logf("fleet: saving state: %v", err)
	}
}

// Snapshot returns a copy of the connector's state.
func (c *Connector) Snapshot() State {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.st
}

func hashJSON(v any) string {
	b, _ := json.Marshal(v)
	h := sha256.Sum256(b)
	return hex.EncodeToString(h[:])
}

// rulesHash ignores the counters (hits_24h, eval_errors) so a busy rule does not count as a change.
func rulesHash(sr *trap.SyncRules) string {
	cp := *sr
	cp.Items = make([]trap.SyncRule, len(sr.Items))
	for i, it := range sr.Items {
		it.HitsLast24h, it.EvalErrors = 0, 0
		cp.Items[i] = it
	}
	if cp.Feed != nil {
		f := *cp.Feed
		f.LastCheck, f.NextCheck = nil, nil
		cp.Feed = &f
	}
	return hashJSON(cp)
}

// SyncOnce does one sync round trip. more is true when there is more to send right away (more
// events or incidents than fit in one sync, or command results to report).
func (c *Connector) SyncOnce(ctx context.Context) (more bool, err error) {
	c.defaults()
	c.mu.Lock()
	creds := c.res.Creds
	st := c.st
	pol := c.policy
	c.mu.Unlock()
	if creds.SensorToken == "" {
		r, err := c.Configured()
		if err != nil {
			return false, err
		}
		if r.Source == "" || r.Source == "enroll" {
			return false, errors.New("not connected to a management server")
		}
		c.switchTo(r)
		c.setResolved(r, c.credSig())
		return c.SyncOnce(ctx)
	}
	now := time.Now().UTC()

	// Events: a cursor above this database's highest ID means a new database; start over.
	maxID, err := c.Source.MaxEventID()
	if err != nil {
		return false, fmt.Errorf("reading events: %w", err)
	}
	if st.EventsThrough > maxID {
		c.logf("fleet: the acknowledged event cursor (%d) is above this database's last event (%d): sending events from the start", st.EventsThrough, maxID)
		st.EventsThrough = 0
		c.mu.Lock()
		c.st.EventsThrough = 0
		c.mu.Unlock()
	}
	events, err := c.Source.SyncEvents(st.EventsThrough, MaxEvents+1)
	if err != nil {
		return false, fmt.Errorf("reading events: %w", err)
	}
	moreEvents := len(events) > MaxEvents
	if moreEvents {
		events = events[:MaxEvents]
	}
	var since time.Time
	if st.IncidentsThrough != nil {
		since = *st.IncidentsThrough
	}
	incidents, err := c.Source.SyncIncidents(since, MaxIncidents)
	if err != nil {
		return false, fmt.Errorf("reading incidents: %w", err)
	}
	moreIncidents := len(incidents) >= MaxIncidents

	req := SyncRequest{Protocol: Protocol, Events: events, MoreEvents: moreEvents, Incidents: incidents,
		Gateway: c.Source.SyncGateway(), CommandResults: st.PendingResults}
	if req.Events == nil {
		req.Events = []trap.SyncEvent{}
	}
	if req.Incidents == nil {
		req.Incidents = []trap.SyncIncident{}
	}
	if req.CommandResults == nil {
		req.CommandResults = []CommandResult{}
	}
	started := c.Source.StartedAt()
	req.Sensor = Sensor{ID: creds.SensorID, Name: creds.Name, Version: version.Version, Hostname: c.Hostname, OS: runtime.GOOS,
		Arch: runtime.GOARCH, StartedAt: started.UTC(), PublicURL: c.Source.PublicURL(), Mode: "up"}
	if !started.IsZero() {
		req.Sensor.UptimeS = int64(time.Since(started).Seconds())
	}
	if req.Sensor.Name == "" {
		req.Sensor.Name = c.Hostname
	}
	req.Policy = PolicyStatus{Errors: st.PolicyErrors}
	if pol != nil {
		req.Policy.Version = pol.Version
	}
	if req.Policy.Errors == nil {
		req.Policy.Errors = []PolicyError{}
	}

	// Decoys and rules: cheap checks first, the full lists only when they are sent.
	if req.DecoysHash, err = c.Source.DecoysHash(); err != nil {
		return false, fmt.Errorf("reading decoys: %w", err)
	}
	if st.Resync || req.DecoysHash != st.DecoysHash {
		decoys, err := c.Source.SyncDecoys()
		if err != nil {
			return false, fmt.Errorf("reading decoys: %w", err)
		}
		if decoys == nil {
			decoys = []trap.SyncDecoy{}
		}
		req.Decoys = decoys
	}
	sr, err := c.Source.SyncRules(false)
	if err != nil {
		return false, fmt.Errorf("reading rules: %w", err)
	}
	rh := ""
	if sr != nil {
		rh = rulesHash(sr)
		c.mu.Lock()
		due := st.Resync || rh != c.lastRulesHash || now.Sub(c.lastRulesSent) >= c.RulesEvery
		c.mu.Unlock()
		if due {
			if req.Rules, err = c.Source.SyncRules(true); err != nil {
				return false, fmt.Errorf("reading rules: %w", err)
			}
		}
	}

	body, err := json.Marshal(req)
	if err != nil {
		return false, err
	}
	// Stay under the body limit: halve the events (then the incidents) until it fits.
	for len(body) > MaxBody && (len(req.Events) > 1 || len(req.Incidents) > 1) {
		if len(req.Events) > 1 {
			req.Events, req.MoreEvents = req.Events[:len(req.Events)/2], true
		} else {
			req.Incidents = req.Incidents[:len(req.Incidents)/2]
			moreIncidents = true
		}
		if body, err = json.Marshal(req); err != nil {
			return false, err
		}
	}

	c.mu.Lock()
	c.st.LastAttempt = &now
	c.mu.Unlock()
	var resp SyncResponse
	if err := post(ctx, c.HTTP, creds.URL+"/sync", creds.SensorToken, body, &resp); err != nil {
		return false, err
	}

	// Success: move the cursors to what the server acknowledged.
	c.mu.Lock()
	prevEvents, prevIncidents := c.st.EventsThrough, c.st.IncidentsThrough
	if resp.Ack.EventsThrough != nil {
		c.st.EventsThrough = *resp.Ack.EventsThrough
	}
	if a := resp.Ack.IncidentsThrough; a != nil && *a != "" {
		if t, err := time.Parse(time.RFC3339Nano, *a); err == nil {
			t = t.UTC()
			c.st.IncidentsThrough = &t
		}
	}
	if resp.Ack.DecoysHash != nil {
		c.st.DecoysHash = *resp.Ack.DecoysHash
	}
	if req.Rules != nil {
		c.lastRulesHash, c.lastRulesSent = rh, now
	}
	if st.Resync && req.Decoys != nil && (req.Rules != nil || sr == nil) {
		c.st.Resync = false
	}
	sent := map[string]bool{}
	for _, r := range req.CommandResults {
		sent[r.ID] = true
	}
	keep := c.st.PendingResults[:0]
	for _, r := range c.st.PendingResults {
		if !sent[r.ID] {
			keep = append(keep, r)
		}
	}
	c.st.PendingResults = keep
	if resp.IntervalS > 0 {
		c.st.IntervalS = resp.IntervalS
	}
	c.st.LastSync, c.st.LastError, c.st.LastErrorAt, c.st.Stopped = &now, "", nil, ""
	recovered := c.failures > 0
	c.failures, c.lastLogged = 0, ""
	advanced := c.st.EventsThrough > prevEvents || (c.st.IncidentsThrough != nil && (prevIncidents == nil || c.st.IncidentsThrough.After(*prevIncidents)))
	c.mu.Unlock()
	if recovered {
		c.logf("fleet: sync with %s works again", creds.URL)
	}

	if len(resp.Policy) > 0 && string(resp.Policy) != "null" {
		c.applyPolicy(resp.Policy)
	}
	ran := false
	for _, cmd := range resp.Commands {
		c.runCommand(ctx, cmd)
		ran = true
	}
	c.save()
	return ran || ((req.MoreEvents || moreIncidents) && advanced), nil
}

func (c *Connector) applyPolicy(raw json.RawMessage) {
	var p Policy
	if err := json.Unmarshal(raw, &p); err != nil {
		c.mu.Lock()
		c.st.PolicyErrors = []PolicyError{{Error: "the policy is not valid JSON: " + clip(err.Error(), 200)}}
		c.mu.Unlock()
		c.logf("fleet: the server sent a policy that is not valid JSON: %v", err)
		return
	}
	if err := writeFile(policyPath(c.Home), raw); err != nil {
		c.logf("fleet: saving the policy: %v", err)
	}
	errs := apply(&p, c.Home, c.Engine)
	c.mu.Lock()
	c.policy = &p
	c.st.PolicyVersion, c.st.PolicyErrors = p.Version, errs
	c.mu.Unlock()
	if len(errs) > 0 {
		c.logf("fleet: applied policy version %d with %d error(s)", p.Version, len(errs))
	} else {
		c.logf("fleet: applied policy version %d", p.Version)
	}
}

// runCommand runs one command (once per command ID) and queues its result for the next sync.
func (c *Connector) runCommand(ctx context.Context, cmd Command) {
	c.mu.Lock()
	for _, d := range c.st.Done {
		if d.ID == cmd.ID && cmd.ID != "" {
			c.queue(d.Result)
			c.mu.Unlock()
			return
		}
	}
	c.mu.Unlock()
	res := CommandResult{ID: cmd.ID, OK: true, Result: map[string]any{}}
	fail := func(err error) {
		res.OK, res.Error = false, clip(err.Error(), 500)
	}
	cctx, cancel := context.WithTimeout(ctx, 2*time.Minute)
	defer cancel()
	switch cmd.Type {
	case "test_alert":
		tr, err := c.Source.FireTest("127.0.0.1")
		if err != nil {
			fail(err)
			break
		}
		type channel struct {
			Name  string `json:"name"`
			OK    bool   `json:"ok"`
			Error string `json:"error"`
			MS    int64  `json:"ms"`
		}
		chs := []channel{}
		for _, ch := range tr.Channels {
			chs = append(chs, channel(ch))
		}
		res.Result = map[string]any{"incident_id": tr.IncidentID, "channels": chs}
	case "feed_update", "feed_rollback":
		var fs trap.FeedStatus
		var err error
		if cmd.Type == "feed_update" {
			fs, err = c.Source.FeedUpdate(cctx)
		} else {
			fs, err = c.Source.FeedRollback(cctx)
		}
		if err != nil {
			fail(err)
			break
		}
		res.Result = fs
	case "resync":
		c.mu.Lock()
		c.st.Resync = true
		c.lastRulesHash = ""
		c.mu.Unlock()
	default:
		fail(errors.New("unknown command"))
	}
	c.mu.Lock()
	c.queue(res)
	if cmd.ID != "" {
		c.st.Done = append(c.st.Done, DoneCommand{ID: cmd.ID, Result: res})
		if len(c.st.Done) > maxDone {
			c.st.Done = append([]DoneCommand(nil), c.st.Done[len(c.st.Done)-maxDone:]...)
		}
	}
	c.mu.Unlock()
}

// queue adds a result to send (c.mu held), replacing an unsent one for the same command.
func (c *Connector) queue(r CommandResult) {
	for i, p := range c.st.PendingResults {
		if p.ID == r.ID {
			c.st.PendingResults[i] = r
			return
		}
	}
	c.st.PendingResults = append(c.st.PendingResults, r)
	if len(c.st.PendingResults) > maxResults {
		c.st.PendingResults = append([]CommandResult(nil), c.st.PendingResults[len(c.st.PendingResults)-maxResults:]...)
	}
}
