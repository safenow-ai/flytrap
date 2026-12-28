package trap

import (
	"context"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/safenow-ai/flytrap/internal/metrics"
	"github.com/safenow-ai/flytrap/internal/model"
	"github.com/safenow-ai/flytrap/internal/rules"
	"github.com/safenow-ai/flytrap/internal/store"
	"github.com/safenow-ai/flytrap/internal/version"
)

// apiV1 is the console API (docs/api.md), the console SPA, metrics and health on the admin listener.
type apiV1 struct {
	s      *Server
	stream *broker
	auth   *consoleAuth
	gw     *gatewayRegistry
	reg    *metrics.Registry
	events *metrics.Vec

	mu     sync.RWMutex
	engine rules.Engine
	feed   Feed

	ready atomic.Bool
	stop  chan struct{}
}

func newAPIV1(s *Server) *apiV1 {
	v := &apiV1{s: s, stream: newBroker(), auth: newConsoleAuth(s.adminToken), gw: newGatewayRegistry(), reg: metrics.NewRegistry(),
		stop: make(chan struct{})}
	v.registerMetrics()
	return v
}

// SetRules connects the rules engine (GET/PATCH /api/v1/rules, metrics).
func (s *Server) SetRules(e rules.Engine) {
	s.v1.mu.Lock()
	s.v1.engine = e
	s.v1.mu.Unlock()
}

// SetFeed connects the rules feed client (/api/v1/rules/feed).
func (s *Server) SetFeed(f Feed) {
	s.v1.mu.Lock()
	s.v1.feed = f
	s.v1.mu.Unlock()
}

// Metrics is the registry served at /metrics on the admin listener. An in-process gateway adds its
// metrics with Metrics().Also(...).
func (s *Server) Metrics() *metrics.Registry { return s.v1.reg }

func (v *apiV1) rulesEngine() rules.Engine {
	v.mu.RLock()
	defer v.mu.RUnlock()
	return v.engine
}

func (v *apiV1) feedClient() Feed {
	v.mu.RLock()
	defer v.mu.RUnlock()
	return v.feed
}

func (v *apiV1) close() {
	select {
	case <-v.stop:
	default:
		close(v.stop)
	}
	v.ready.Store(false)
	v.stream.close()
}

// consoleRoutes mounts everything the admin listener serves besides the CLI's /api/*.
func (s *Server) consoleRoutes(mux *http.ServeMux) {
	v := s.v1
	api := http.NewServeMux()
	api.HandleFunc("GET /api/v1/session", v.getSession)
	api.HandleFunc("DELETE /api/v1/session", v.logout)
	api.HandleFunc("GET /api/v1/overview", v.overview)
	api.HandleFunc("GET /api/v1/events", v.listEvents)
	api.HandleFunc("GET /api/v1/incidents", v.listIncidents)
	api.HandleFunc("GET /api/v1/incidents/{id}", v.getIncident)
	api.HandleFunc("GET /api/v1/decoys", v.listDecoys)
	api.HandleFunc("GET /api/v1/rules", v.listRules)
	api.HandleFunc("GET /api/v1/rules/custom", v.customRules)
	api.HandleFunc("PATCH /api/v1/rules/{id}", v.patchRule)
	api.HandleFunc("GET /api/v1/rules/feed", v.feedStatus)
	api.HandleFunc("POST /api/v1/rules/feed/update", v.feedAction)
	api.HandleFunc("POST /api/v1/rules/feed/rollback", v.feedAction)
	api.HandleFunc("GET /api/v1/gateway", v.gatewayStatus)
	api.HandleFunc("POST /api/v1/gateway/report", v.gatewayReport)
	api.HandleFunc("GET /api/v1/settings", v.settings)
	api.HandleFunc("POST /api/v1/settings/test-alert", v.testAlert)
	api.HandleFunc("GET /api/v1/stream", v.streamHandler)
	api.HandleFunc("/api/v1/", func(w http.ResponseWriter, r *http.Request) {
		apiErr(w, http.StatusNotFound, errors.New("no such endpoint"))
	})
	mux.HandleFunc("POST /api/v1/session", v.login)
	mux.Handle("/api/v1/", v.protect(api))
	mux.Handle("GET /metrics", v.reg.Handler())
	mux.HandleFunc("GET /healthz", func(w http.ResponseWriter, r *http.Request) { plain(w, 200, "ok\n") })
	mux.HandleFunc("GET /readyz", func(w http.ResponseWriter, r *http.Request) {
		if !v.ready.Load() || s.st.Setting("words") == "" {
			plain(w, http.StatusServiceUnavailable, "not ready\n")
			return
		}
		plain(w, 200, "ok\n")
	})
	mux.HandleFunc("GET /login", v.loginLink)
	mux.Handle("/", v.spa())
}

func plain(w http.ResponseWriter, code int, s string) {
	w.Header().Set("Content-Type", "text/plain; charset=utf-8")
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(code)
	_, _ = io.WriteString(w, s)
}

// ---- authentication ----

const (
	consoleCookie  = "flytrap_console"
	csrfHeader     = "X-Flytrap-CSRF"
	sessionTTL     = 12 * time.Hour
	loginFailLimit = 10
)

// consoleAuth issues stateless, signed session cookies (they survive restarts; rotating the admin
// token revokes them all) and derives the CSRF token from the cookie.
type consoleAuth struct {
	token string
	key   []byte

	mu      sync.Mutex
	revoked map[string]time.Time // cookie nonce -> expiry (logout)
	fails   map[string][]time.Time
}

func newConsoleAuth(adminToken string) *consoleAuth {
	k := sha256.Sum256([]byte("flytrap console session v1\x00" + adminToken))
	return &consoleAuth{token: adminToken, key: k[:], revoked: map[string]time.Time{}, fails: map[string][]time.Time{}}
}

func (a *consoleAuth) mac(parts ...string) []byte {
	m := hmac.New(sha256.New, a.key)
	for _, p := range parts {
		m.Write([]byte(p))
		m.Write([]byte{0})
	}
	return m.Sum(nil)
}

var b64 = base64.RawURLEncoding

func (a *consoleAuth) issue(now time.Time) (value string, exp time.Time) {
	exp = now.Add(sessionTTL).UTC().Truncate(time.Second)
	payload := make([]byte, 8+16)
	binary.BigEndian.PutUint64(payload, uint64(exp.Unix()))
	_, _ = rand.Read(payload[8:])
	p := b64.EncodeToString(payload)
	return p + "." + b64.EncodeToString(a.mac("session", p)), exp
}

// verify returns the expiry and nonce of a valid, unexpired, unrevoked cookie value.
func (a *consoleAuth) verify(value string, now time.Time) (time.Time, string, bool) {
	p, sig, ok := strings.Cut(value, ".")
	if !ok || len(value) > 200 {
		return time.Time{}, "", false
	}
	got, err := b64.DecodeString(sig)
	if err != nil || !hmac.Equal(got, a.mac("session", p)) {
		return time.Time{}, "", false
	}
	raw, err := b64.DecodeString(p)
	if err != nil || len(raw) != 24 {
		return time.Time{}, "", false
	}
	exp := time.Unix(int64(binary.BigEndian.Uint64(raw)), 0).UTC()
	if !now.Before(exp) {
		return time.Time{}, "", false
	}
	nonce := hex.EncodeToString(raw[8:])
	a.mu.Lock()
	_, gone := a.revoked[nonce]
	a.mu.Unlock()
	return exp, nonce, !gone
}

func (a *consoleAuth) csrf(cookieValue string) string {
	return b64.EncodeToString(a.mac("csrf", cookieValue))[:32]
}

func (a *consoleAuth) revoke(nonce string, exp time.Time) {
	a.mu.Lock()
	defer a.mu.Unlock()
	now := time.Now()
	for n, e := range a.revoked {
		if now.After(e) {
			delete(a.revoked, n)
		}
	}
	a.revoked[nonce] = exp
}

// allowLogin is a per-address limit on failed logins.
func (a *consoleAuth) allowLogin(ip string, now time.Time) bool {
	a.mu.Lock()
	defer a.mu.Unlock()
	if len(a.fails) > 10000 {
		a.fails = map[string][]time.Time{}
	}
	var keep []time.Time
	for _, t := range a.fails[ip] {
		if now.Sub(t) < time.Minute {
			keep = append(keep, t)
		}
	}
	a.fails[ip] = keep
	return len(keep) < loginFailLimit
}

func (a *consoleAuth) failed(ip string, now time.Time) {
	a.mu.Lock()
	a.fails[ip] = append(a.fails[ip], now)
	a.mu.Unlock()
}

func (a *consoleAuth) tokenOK(t string) bool {
	return t != "" && subtle.ConstantTimeCompare([]byte(t), []byte(a.token)) == 1
}

type authInfo struct {
	method string // bearer | cookie
	cookie string
	nonce  string
	exp    time.Time
}

func (a *consoleAuth) check(r *http.Request) (authInfo, bool) {
	if h := r.Header.Get("Authorization"); h != "" {
		if t, ok := strings.CutPrefix(h, "Bearer "); ok && a.tokenOK(t) {
			return authInfo{method: "bearer"}, true
		}
		return authInfo{}, false
	}
	c, err := r.Cookie(consoleCookie)
	if err != nil {
		return authInfo{}, false
	}
	exp, nonce, ok := a.verify(c.Value, time.Now())
	if !ok {
		return authInfo{}, false
	}
	return authInfo{method: "cookie", cookie: c.Value, nonce: nonce, exp: exp}, true
}

type ctxKey struct{}

func isWrite(m string) bool {
	return m == http.MethodPost || m == http.MethodPut || m == http.MethodPatch || m == http.MethodDelete
}

// protect requires the admin token or a console session; cookie sessions need the CSRF header on
// writes and must not come from another site.
func (v *apiV1) protect(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Cache-Control", "no-store")
		w.Header().Set("X-Content-Type-Options", "nosniff")
		ai, ok := v.auth.check(r)
		if !ok {
			apiErr(w, http.StatusUnauthorized, errors.New("unauthorized"))
			return
		}
		if ai.method == "cookie" {
			if site := r.Header.Get("Sec-Fetch-Site"); site == "cross-site" || site == "same-site" {
				apiErr(w, http.StatusForbidden, errors.New("cross-site request refused"))
				return
			}
			if isWrite(r.Method) && subtle.ConstantTimeCompare([]byte(r.Header.Get(csrfHeader)), []byte(v.auth.csrf(ai.cookie))) != 1 {
				apiErr(w, http.StatusForbidden, errors.New("missing or wrong "+csrfHeader+" header"))
				return
			}
		}
		next.ServeHTTP(w, r.WithContext(context.WithValue(r.Context(), ctxKey{}, ai)))
	})
}

func authFrom(r *http.Request) authInfo {
	ai, _ := r.Context().Value(ctxKey{}).(authInfo)
	return ai
}

type sessionResp struct {
	Authenticated bool       `json:"authenticated"`
	Method        string     `json:"method"`
	CSRFToken     string     `json:"csrf_token"`
	ExpiresAt     *time.Time `json:"expires_at"`
	Version       string     `json:"version"`
}

func remoteIP(r *http.Request) string {
	h, _, err := net.SplitHostPort(r.RemoteAddr)
	if err != nil {
		return r.RemoteAddr
	}
	return h
}

func (v *apiV1) startSession(w http.ResponseWriter, r *http.Request) sessionResp {
	val, exp := v.auth.issue(time.Now())
	http.SetCookie(w, &http.Cookie{Name: consoleCookie, Value: val, Path: "/", HttpOnly: true, SameSite: http.SameSiteStrictMode,
		Secure: r.TLS != nil, Expires: exp, MaxAge: int(sessionTTL.Seconds())})
	return sessionResp{Authenticated: true, Method: "cookie", CSRFToken: v.auth.csrf(val), ExpiresAt: &exp, Version: version.Version}
}

func (v *apiV1) login(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	ip, now := remoteIP(r), time.Now()
	if !v.auth.allowLogin(ip, now) {
		w.Header().Set("Retry-After", "60")
		apiErr(w, http.StatusTooManyRequests, errors.New("too many failed logins; try again in a minute"))
		return
	}
	var req struct {
		Token string `json:"token"`
	}
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 1<<20)).Decode(&req); err != nil {
		apiErr(w, http.StatusBadRequest, errors.New("body must be {\"token\": \"...\"}"))
		return
	}
	if !v.auth.tokenOK(strings.TrimSpace(req.Token)) {
		v.auth.failed(ip, now)
		apiErr(w, http.StatusUnauthorized, errors.New("wrong token"))
		return
	}
	writeJSON(w, 200, v.startSession(w, r))
}

func (v *apiV1) loginLink(w http.ResponseWriter, r *http.Request) {
	ip, now := remoteIP(r), time.Now()
	if !v.auth.allowLogin(ip, now) {
		plain(w, http.StatusTooManyRequests, "Too many failed logins. Try again in a minute.\n")
		return
	}
	if !v.auth.tokenOK(r.URL.Query().Get("token")) {
		v.auth.failed(ip, now)
		plain(w, http.StatusUnauthorized, "Wrong token. Use the login link printed by `flytrap up`, or sign in with the admin token.\n")
		return
	}
	v.startSession(w, r)
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("Referrer-Policy", "no-referrer")
	http.Redirect(w, r, "/", http.StatusSeeOther)
}

func (v *apiV1) getSession(w http.ResponseWriter, r *http.Request) {
	ai := authFrom(r)
	resp := sessionResp{Authenticated: true, Method: ai.method, Version: version.Version}
	if ai.method == "cookie" {
		resp.CSRFToken = v.auth.csrf(ai.cookie)
		exp := ai.exp
		resp.ExpiresAt = &exp
	}
	writeJSON(w, 200, resp)
}

func (v *apiV1) logout(w http.ResponseWriter, r *http.Request) {
	if ai := authFrom(r); ai.method == "cookie" {
		v.auth.revoke(ai.nonce, ai.exp)
	}
	http.SetCookie(w, &http.Cookie{Name: consoleCookie, Value: "", Path: "/", HttpOnly: true, SameSite: http.SameSiteStrictMode,
		Secure: r.TLS != nil, MaxAge: -1, Expires: time.Unix(0, 0)})
	w.WriteHeader(http.StatusNoContent)
}

// ---- shapes ----

type apiEvent struct {
	ID         int64             `json:"id"`
	IncidentID string            `json:"incident_id"`
	DecoyID    string            `json:"decoy_id"`
	DecoyType  string            `json:"decoy_type"`
	Kind       string            `json:"kind"`
	Protocol   string            `json:"protocol"`
	SourceIP   string            `json:"source_ip"`
	UserAgent  string            `json:"user_agent"`
	Method     string            `json:"method"`
	Path       string            `json:"path"`
	Headers    map[string]string `json:"headers"`
	Detail     map[string]any    `json:"detail"`
	Time       time.Time         `json:"time"`
	Label      string            `json:"label"`
}

func toAPIEvent(e model.Event, label string) apiEvent {
	a := apiEvent{ID: e.ID, IncidentID: e.IncidentID, DecoyID: e.DecoyID, DecoyType: e.DecoyType, Kind: e.Kind, Protocol: e.Protocol,
		SourceIP: e.SourceIP, UserAgent: e.UserAgent, Method: e.Method, Path: e.Path, Headers: e.Headers, Detail: e.Detail, Time: e.Time,
		Label: label}
	if a.Headers == nil {
		a.Headers = map[string]string{}
	}
	if a.Detail == nil {
		a.Detail = map[string]any{}
	}
	return a
}

type apiVerdict struct {
	Label      string   `json:"label"`
	Confidence float64  `json:"confidence"`
	Evidence   []string `json:"evidence"`
}

func toAPIVerdict(v model.Verdict) apiVerdict {
	a := apiVerdict{Label: v.Label, Confidence: v.Confidence, Evidence: v.Evidence}
	if a.Label == "" {
		a.Label = model.LabelUnknown
	}
	if a.Evidence == nil {
		a.Evidence = []string{}
	}
	return a
}

type apiIncident struct {
	ID             string            `json:"id"`
	SourceIP       string            `json:"source_ip"`
	ASN            string            `json:"asn"`
	UserAgent      string            `json:"user_agent"`
	FirstSeen      time.Time         `json:"first_seen"`
	LastSeen       time.Time         `json:"last_seen"`
	EventCount     int               `json:"event_count"`
	DecoyIDs       []string          `json:"decoy_ids"`
	Verdict        apiVerdict        `json:"verdict"`
	TarpitRequests int               `json:"tarpit_requests"`
	TarpitSeconds  float64           `json:"tarpit_seconds"`
	Internal       bool              `json:"internal"`
	Test           bool              `json:"test"`
	Attribution    map[string]string `json:"attribution"`
	RuleHits       int               `json:"rule_hits"`
}

func toAPIIncident(in *model.Incident, ruleHits int) apiIncident {
	a := apiIncident{ID: in.ID, SourceIP: in.SourceIP, ASN: in.ASN, UserAgent: in.UserAgent, FirstSeen: in.FirstSeen, LastSeen: in.LastSeen,
		EventCount: in.EventCount, DecoyIDs: in.DecoyIDs, Verdict: toAPIVerdict(in.Verdict), TarpitRequests: in.TarpitRequests,
		TarpitSeconds: in.TarpitSeconds, Internal: in.Internal, Test: in.Test, Attribution: in.Attribution, RuleHits: ruleHits}
	if a.DecoyIDs == nil {
		a.DecoyIDs = []string{}
	}
	if a.Attribution == nil {
		a.Attribution = map[string]string{}
	}
	return a
}

func (v *apiV1) incidents(in []*model.Incident) []apiIncident {
	ids := make([]string, len(in))
	for i, x := range in {
		ids[i] = x.ID
	}
	counts, _ := v.s.st.RuleHitCounts(ids)
	out := make([]apiIncident, 0, len(in))
	for _, x := range in {
		out = append(out, toAPIIncident(x, counts[x.ID]))
	}
	return out
}

type apiDecoy struct {
	ID          string            `json:"id"`
	Type        string            `json:"type"`
	PackID      string            `json:"pack_id"`
	Location    string            `json:"location"`
	Host        string            `json:"host"`
	Root        string            `json:"root"`
	File        string            `json:"file"`
	Mode        string            `json:"mode"`
	ParentID    string            `json:"parent_id"`
	Status      string            `json:"status"`
	Source      string            `json:"source"`
	Meta        map[string]string `json:"meta"`
	CreatedAt   time.Time         `json:"created_at"`
	RemovedAt   *time.Time        `json:"removed_at"`
	LastTouched *time.Time        `json:"last_touched"`
	Touches     int               `json:"touches"`
}

func decoySource(d *model.Decoy) string {
	switch d.Mode {
	case "chain":
		return "chain"
	case "ci":
		return "ci"
	case "gateway":
		return "gateway"
	}
	return "planted"
}

func toAPIDecoy(d *model.Decoy, t store.DecoyTouch) apiDecoy {
	a := apiDecoy{ID: d.ID, Type: d.Type, PackID: d.PackID, Location: d.Location, Host: d.Host, Root: d.Root, File: d.File, Mode: d.Mode,
		ParentID: d.ParentID, Status: d.Status, Source: decoySource(d), Meta: d.Meta, CreatedAt: d.CreatedAt, RemovedAt: d.RemovedAt,
		LastTouched: d.LastTrippedAt, Touches: t.Count}
	if a.Meta == nil {
		a.Meta = map[string]string{}
	}
	if a.LastTouched == nil && t.Count > 0 {
		last := t.Last
		a.LastTouched = &last
	}
	return a
}

// ---- cursors and parameters ----

func encodeCursor(kind string, tsv int64, id string) string {
	return b64.EncodeToString([]byte(kind + ":" + strconv.FormatInt(tsv, 10) + ":" + id))
}

func decodeCursor(kind, c string) (int64, string, error) {
	raw, err := b64.DecodeString(c)
	if err != nil {
		return 0, "", errors.New("invalid cursor")
	}
	parts := strings.SplitN(string(raw), ":", 3)
	if len(parts) != 3 || parts[0] != kind {
		return 0, "", errors.New("invalid cursor")
	}
	tsv, err := strconv.ParseInt(parts[1], 10, 64)
	if err != nil || tsv <= 0 {
		return 0, "", errors.New("invalid cursor")
	}
	return tsv, parts[2], nil
}

func parseLimit(r *http.Request) (int, error) {
	s := r.URL.Query().Get("limit")
	if s == "" {
		return 50, nil
	}
	n, err := strconv.Atoi(s)
	if err != nil || n < 1 || n > 500 {
		return 0, errors.New("limit must be 1 to 500")
	}
	return n, nil
}

func parseTime(name, s string) (time.Time, error) {
	if s == "" {
		return time.Time{}, nil
	}
	t, err := time.Parse(time.RFC3339Nano, s)
	if err != nil {
		return time.Time{}, fmt.Errorf("%s must be an RFC 3339 time", name)
	}
	return t, nil
}

var validLabels = map[string]bool{model.LabelAIAgent: true, model.LabelScanner: true, model.LabelHuman: true, model.LabelInternal: true,
	model.LabelUnknown: true, model.LabelTest: true}

type page[T any] struct {
	Items      []T     `json:"items"`
	NextCursor *string `json:"next_cursor"`
}

// ---- handlers ----

func (v *apiV1) listEvents(w http.ResponseWriter, r *http.Request) {
	q := r.URL.Query()
	limit, err := parseLimit(r)
	if err != nil {
		apiErr(w, 400, err)
		return
	}
	eq := store.EventQuery{Label: q.Get("label"), Rule: q.Get("rule"), Decoy: q.Get("decoy"), Source: q.Get("source"),
		Incident: q.Get("incident"), Q: strings.TrimSpace(q.Get("q")), Limit: limit + 1}
	if eq.Label != "" && !validLabels[eq.Label] {
		apiErr(w, 400, fmt.Errorf("unknown label %q", eq.Label))
		return
	}
	if eq.From, err = parseTime("from", q.Get("from")); err != nil {
		apiErr(w, 400, err)
		return
	}
	if eq.To, err = parseTime("to", q.Get("to")); err != nil {
		apiErr(w, 400, err)
		return
	}
	for _, k := range strings.Split(q.Get("kind"), ",") {
		if k = strings.TrimSpace(k); k != "" {
			eq.Kinds = append(eq.Kinds, k)
		}
	}
	if c := q.Get("cursor"); c != "" {
		tsv, id, err := decodeCursor("e", c)
		n, perr := strconv.ParseInt(id, 10, 64)
		if err != nil || perr != nil {
			apiErr(w, 400, errors.New("invalid cursor"))
			return
		}
		eq.BeforeTS, eq.BeforeID = tsv, n
	}
	rows, err := v.s.st.ListEventsPage(eq)
	if err != nil {
		apiErr(w, 500, err)
		return
	}
	out := page[apiEvent]{Items: make([]apiEvent, 0, len(rows))}
	if len(rows) > limit {
		rows = rows[:limit]
		last := rows[len(rows)-1]
		c := encodeCursor("e", store.TS(last.Time), strconv.FormatInt(last.ID, 10))
		out.NextCursor = &c
	}
	for _, e := range rows {
		out.Items = append(out.Items, toAPIEvent(e.Event, e.Label))
	}
	writeJSON(w, 200, out)
}

func (v *apiV1) listIncidents(w http.ResponseWriter, r *http.Request) {
	q := r.URL.Query()
	limit, err := parseLimit(r)
	if err != nil {
		apiErr(w, 400, err)
		return
	}
	iq := store.IncidentQuery{Label: q.Get("label"), Q: strings.TrimSpace(q.Get("q")), IncludeTest: q.Get("include_test") == "true", Limit: limit + 1}
	if iq.Label != "" && !validLabels[iq.Label] {
		apiErr(w, 400, fmt.Errorf("unknown label %q", iq.Label))
		return
	}
	if c := q.Get("cursor"); c != "" {
		if iq.BeforeTS, iq.BeforeID, err = decodeCursor("i", c); err != nil {
			apiErr(w, 400, err)
			return
		}
	}
	in, err := v.s.st.ListIncidentsPage(iq)
	if err != nil {
		apiErr(w, 500, err)
		return
	}
	out := page[apiIncident]{}
	if len(in) > limit {
		in = in[:limit]
		last := in[len(in)-1]
		c := encodeCursor("i", store.TS(last.LastSeen), last.ID)
		out.NextCursor = &c
	}
	out.Items = v.incidents(in)
	writeJSON(w, 200, out)
}

const maxDetailEvents = 1000

type attribution struct {
	SelfReported map[string]string `json:"self_reported"`
	Verified     bool              `json:"verified"`
}

func (v *apiV1) getIncident(w http.ResponseWriter, r *http.Request) {
	in, err := v.s.st.GetIncident(r.PathValue("id"))
	if errors.Is(err, store.ErrNotFound) {
		apiErr(w, 404, errors.New("no such incident"))
		return
	}
	if err != nil {
		apiErr(w, 500, err)
		return
	}
	evs, err := v.s.st.IncidentEventsHead(in.ID, maxDetailEvents+1)
	if err != nil {
		apiErr(w, 500, err)
		return
	}
	truncated := len(evs) > maxDetailEvents
	if truncated {
		evs = evs[:maxDetailEvents]
	}
	label := in.Verdict.Label
	events := make([]apiEvent, 0, len(evs))
	for _, e := range evs {
		events = append(events, toAPIEvent(e, label))
	}
	touches, _ := v.s.st.DecoyTouches()
	ds := []apiDecoy{}
	for _, id := range in.DecoyIDs {
		if d, err := v.s.st.GetDecoy(id); err == nil {
			ds = append(ds, toAPIDecoy(d, touches[id]))
		}
	}
	hits, err := v.s.st.IncidentRuleHits(in.ID)
	if err != nil {
		apiErr(w, 500, err)
		return
	}
	sessions, err := v.s.st.IncidentGatewaySessions(in.ID)
	if err != nil {
		apiErr(w, 500, err)
		return
	}
	n := 0
	for _, h := range hits {
		n += h.Count
	}
	ai := toAPIIncident(in, n)
	writeJSON(w, 200, map[string]any{
		"incident": ai, "events": events, "events_truncated": truncated, "decoys": ds, "rule_hits": hits,
		"verdict": ai.Verdict, "attribution": attribution{SelfReported: ai.Attribution}, "sessions": sessions,
	})
}

func (v *apiV1) listDecoys(w http.ResponseWriter, r *http.Request) {
	f := store.DecoyFilter{Statuses: []string{model.StatusActive, model.StatusRemoved}}
	switch st := r.URL.Query().Get("status"); st {
	case "":
	case model.StatusActive, model.StatusRemoved:
		f.Statuses = []string{st}
	default:
		apiErr(w, 400, errors.New("status must be active or removed"))
		return
	}
	src := r.URL.Query().Get("source")
	if src != "" && src != "planted" && src != "chain" && src != "gateway" && src != "ci" {
		apiErr(w, 400, errors.New("source must be planted, chain, gateway or ci"))
		return
	}
	ds, err := v.s.st.ListDecoys(f)
	if err != nil {
		apiErr(w, 500, err)
		return
	}
	touches, err := v.s.st.DecoyTouches()
	if err != nil {
		apiErr(w, 500, err)
		return
	}
	out := make([]apiDecoy, 0, len(ds))
	for _, d := range ds {
		if src != "" && decoySource(d) != src {
			continue
		}
		out = append(out, toAPIDecoy(d, touches[d.ID]))
	}
	writeJSON(w, 200, map[string]any{"items": out})
}

var overviewRanges = map[string]struct {
	step time.Duration
	n    int
}{
	"1h":  {5 * time.Minute, 12},
	"24h": {time.Hour, 24},
	"7d":  {6 * time.Hour, 28},
	"30d": {24 * time.Hour, 30},
}

func (v *apiV1) overview(w http.ResponseWriter, r *http.Request) {
	rng := r.URL.Query().Get("range")
	if rng == "" {
		rng = "24h"
	}
	spec, ok := overviewRanges[rng]
	if !ok {
		apiErr(w, 400, errors.New("range must be 1h, 24h, 7d or 30d"))
		return
	}
	// Buckets end at the next step boundary, so the last bucket is the current, partial one.
	to := time.Now().UTC().Truncate(spec.step).Add(spec.step)
	from := to.Add(-time.Duration(spec.n) * spec.step)
	o, err := v.s.st.BuildOverview(from, to, spec.step, spec.n)
	if err != nil {
		apiErr(w, 500, err)
		return
	}
	latest, err := v.s.st.ListIncidentsPage(store.IncidentQuery{Limit: 10})
	if err != nil {
		apiErr(w, 500, err)
		return
	}
	writeJSON(w, 200, map[string]any{
		"range": rng, "from": from, "to": to, "bucket_seconds": int(spec.step.Seconds()), "totals": o.Totals, "series": o.Series,
		"top_sources": o.TopSources, "top_rules": o.TopRules, "top_decoys": o.TopDecoys, "latest_incidents": v.incidents(latest),
	})
}

func (v *apiV1) settings(w http.ResponseWriter, r *http.Request) {
	s := v.s
	type ch struct {
		Name        string     `json:"name"`
		LastOK      *time.Time `json:"last_ok"`
		LastError   string     `json:"last_error"`
		LastErrorAt *time.Time `json:"last_error_at"`
	}
	chs := []ch{}
	for _, c := range s.Alerts.Status() {
		x := ch{Name: c.Name, LastError: c.LastError}
		if !c.LastOK.IsZero() {
			t := c.LastOK.UTC()
			x.LastOK = &t
		}
		if !c.LastErrAt.IsZero() {
			t := c.LastErrAt.UTC()
			x.LastErrorAt = &t
		}
		chs = append(chs, x)
	}
	trapAddr, dashAddr, pgAddr := s.Addrs()
	if pgAddr == "" {
		pgAddr = s.cfg.Postgres.Listen
	}
	e := v.rulesEngine()
	writeJSON(w, 200, map[string]any{
		"version":  version.Version,
		"uptime_s": int(time.Since(s.started).Seconds()),
		"trap": map[string]any{"public_url": s.cfg.Trap.PublicURL, "listen": trapAddr,
			"postgres": map[string]any{"enabled": s.cfg.Postgres.Enabled, "listen": pgAddr,
				"public": net.JoinHostPort(s.cfg.Postgres.PublicHost, strconv.Itoa(s.cfg.Postgres.PublicPort))}},
		"admin":          map[string]any{"listen": dashAddr},
		"alerts":         chs,
		"retention_days": s.cfg.RetentionDays,
		"gateway":        map[string]any{"configured": s.cfg.Gateway.Configured() || v.gw.any()},
		"rules":          map[string]any{"mode": globalMode(e), "loaded": e != nil},
	})
}

func (v *apiV1) testAlert(w http.ResponseWriter, r *http.Request) {
	res, err := v.s.FireTest(remoteIP(r))
	if err != nil {
		apiErr(w, 500, err)
		return
	}
	type channel struct {
		Name  string `json:"name"`
		OK    bool   `json:"ok"`
		Error string `json:"error"`
		MS    int64  `json:"ms"`
	}
	chs := []channel{}
	for _, c := range res.Channels {
		chs = append(chs, channel(c))
	}
	writeJSON(w, 200, map[string]any{"incident_id": res.IncidentID, "channels": chs})
}
