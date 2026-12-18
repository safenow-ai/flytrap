package trap

import (
	"context"
	"crypto/subtle"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/http"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/safenow-ai/flytrap/internal/decoys"
	"github.com/safenow-ai/flytrap/internal/model"
	"github.com/safenow-ai/flytrap/internal/store"
	"github.com/safenow-ai/flytrap/internal/token"
	"github.com/safenow-ai/flytrap/internal/version"
)

func (s *Server) adminHandler() http.Handler {
	api := http.NewServeMux()
	api.HandleFunc("GET /api/status", s.apiStatus)
	api.HandleFunc("POST /api/test", s.apiTest)
	api.HandleFunc("POST /api/materials", s.apiMaterials)
	api.HandleFunc("POST /api/decoys/activate", s.apiActivate)
	api.HandleFunc("GET /api/decoys", s.apiDecoys)
	api.HandleFunc("POST /api/decoys/{id}/remove", s.apiRemove)
	api.HandleFunc("POST /api/decoys/quiet", s.apiQuiet)
	api.HandleFunc("POST /api/file-open", s.apiFileOpen)
	api.HandleFunc("GET /api/allowlist", s.apiAllowlist)
	api.HandleFunc("GET /api/incidents", s.apiIncidents)
	api.HandleFunc("GET /api/incidents/{id}", s.apiIncident)
	api.HandleFunc("GET /api/aws", s.apiAWS)
	api.HandleFunc("POST /api/aws/keys", s.apiAWSKeys)

	mux := http.NewServeMux()
	mux.Handle("/api/", s.requireToken(api))
	s.dashboardRoutes(mux)
	return mux
}

func (s *Server) requireToken(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		got := strings.TrimPrefix(r.Header.Get("Authorization"), "Bearer ")
		if subtle.ConstantTimeCompare([]byte(got), []byte(s.adminToken)) != 1 {
			writeJSON(w, http.StatusUnauthorized, map[string]string{"error": "missing or wrong admin token"})
			return
		}
		next.ServeHTTP(w, r)
	})
}

func readJSON(r *http.Request, v any) error {
	dec := json.NewDecoder(http.MaxBytesReader(nil, r.Body, 8<<20))
	return dec.Decode(v)
}

func apiErr(w http.ResponseWriter, code int, err error) {
	writeJSON(w, code, map[string]string{"error": err.Error()})
}

// Check is one line of the health view.
type Check struct {
	Name   string `json:"name"`
	OK     bool   `json:"ok"`
	Detail string `json:"detail"`
}

// Status is GET /api/status.
type Status struct {
	Version      string         `json:"version"`
	Uptime       string         `json:"uptime"`
	PublicURL    string         `json:"public_url"`
	TrapAddr     string         `json:"trap_addr"`
	PGAddr       string         `json:"postgres_addr"`
	PGPublic     string         `json:"postgres_public"`
	Decoys       map[string]int `json:"decoys"`
	ByType       map[string]int `json:"by_type"`
	AWSKeys      int            `json:"aws_keys"`
	AWSFree      int            `json:"aws_keys_free"`
	LastAWS      *time.Time     `json:"last_aws_ingest,omitempty"`
	LastTrip     *model.Event   `json:"last_trip,omitempty"`
	Incidents24h int            `json:"incidents_24h"`
	Dropped      int64          `json:"dropped_events"` // over the per-source rate limit
	Checks       []Check        `json:"checks"`
}

// BuildStatus collects the status shown by `flytrap status` and the health page.
func (s *Server) BuildStatus() Status {
	trapAddr, _, pgAddr := s.Addrs()
	st := Status{Version: version.Version, Uptime: time.Since(s.started).Round(time.Second).String(), PublicURL: s.cfg.Trap.PublicURL,
		TrapAddr: trapAddr, PGAddr: pgAddr, PGPublic: net.JoinHostPort(s.cfg.Postgres.PublicHost, strconv.Itoa(s.cfg.Postgres.PublicPort)),
		Decoys: map[string]int{}, ByType: map[string]int{}}
	ds, _ := s.st.ListDecoys(store.DecoyFilter{Statuses: []string{model.StatusActive, model.StatusRemoved}})
	for _, d := range ds {
		st.Decoys[d.Status]++
		if d.Status == model.StatusActive {
			st.ByType[d.Type]++
		}
	}
	keys, _ := s.st.ListAWSKeys()
	st.AWSKeys = len(keys)
	for _, k := range keys {
		if k.DecoyID == "" {
			st.AWSFree++
		}
	}
	if t := s.LastAWSIngest(); !t.IsZero() {
		st.LastAWS = &t
	}
	if evs, _ := s.st.RecentEvents(50); len(evs) > 0 {
		for i := range evs {
			if evs[i].DecoyID != "" || evs[i].Kind == "test" {
				st.LastTrip = &evs[i]
				break
			}
		}
	}
	st.Incidents24h = s.st.CountIncidentsSince(time.Now().Add(-24 * time.Hour))
	st.Dropped = s.dropped.Load()

	// Health: is the trap reachable, is AWS forwarding working, are alert channels tested.
	trapOK := false
	if trapAddr != "" {
		_, port, _ := net.SplitHostPort(trapAddr)
		if c, err := net.DialTimeout("tcp", net.JoinHostPort("127.0.0.1", port), time.Second); err == nil {
			c.Close()
			trapOK = true
		}
	}
	st.Checks = append(st.Checks, Check{"Trap server reachable", trapOK, trapAddr + " · decoys point at " + s.cfg.Trap.PublicURL})
	if s.cfg.Postgres.Enabled {
		st.Checks = append(st.Checks, Check{"Postgres listener", pgAddr != "", pgAddr})
	}
	switch {
	case len(keys) == 0:
		st.Checks = append(st.Checks, Check{"AWS canary forwarding", false, "no canary keys registered (flytrap aws init)"})
	case st.LastAWS == nil:
		st.Checks = append(st.Checks, Check{"AWS canary forwarding", false, fmt.Sprintf("%d keys registered; no CloudTrail event received yet", len(keys))})
	default:
		st.Checks = append(st.Checks, Check{"AWS canary forwarding", true, "last event " + st.LastAWS.Format(time.RFC3339)})
	}
	chs := s.Alerts.Status()
	if len(chs) == 0 {
		st.Checks = append(st.Checks, Check{"Alert channels", false, "none configured: alerts go to the dashboard and JSON log only"})
	}
	for _, c := range chs {
		switch {
		case c.LastError != "":
			st.Checks = append(st.Checks, Check{"Alerts: " + c.Name, false, c.LastError})
		case c.LastOK.IsZero():
			st.Checks = append(st.Checks, Check{"Alerts: " + c.Name, false, "not tested yet (flytrap test)"})
		default:
			st.Checks = append(st.Checks, Check{"Alerts: " + c.Name, true, "last sent " + c.LastOK.Format(time.RFC3339)})
		}
	}
	return st
}

func (s *Server) apiStatus(w http.ResponseWriter, r *http.Request) {
	writeJSON(w, 200, s.BuildStatus())
}

// TestResult is POST /api/test.
type TestResult struct {
	IncidentID string          `json:"incident_id"`
	Channels   []ChannelResult `json:"channels"`
}

// ChannelResult is one channel's test outcome.
type ChannelResult struct {
	Name  string `json:"name"`
	OK    bool   `json:"ok"`
	Error string `json:"error,omitempty"`
	MS    int64  `json:"ms"`
}

// FireTest records a test trip and sends its alert to every channel, synchronously.
func (s *Server) FireTest(ip string) (TestResult, error) {
	start := time.Now()
	inc, err := s.Record(model.Event{Kind: "test", Protocol: "test", DecoyType: model.TypeTest, SourceIP: ip, UserAgent: "flytrap-test",
		Path: "/test"})
	if err != nil {
		return TestResult{}, err
	}
	res := TestResult{IncidentID: inc.ID}
	a, err := s.buildAlert(inc.ID)
	if err != nil {
		return res, err
	}
	refs := s.Alerts.SendAll(context.Background(), a, map[string]string{})
	_ = s.st.SetAlertState(inc.ID, refs)
	for _, c := range s.Alerts.Status() {
		cr := ChannelResult{Name: c.Name, OK: c.LastError == "" && !c.LastOK.IsZero(), Error: c.LastError, MS: time.Since(start).Milliseconds()}
		res.Channels = append(res.Channels, cr)
	}
	return res, nil
}

func (s *Server) apiTest(w http.ResponseWriter, r *http.Request) {
	ip, _, _ := net.SplitHostPort(r.RemoteAddr)
	res, err := s.FireTest(ip)
	if err != nil {
		apiErr(w, 500, err)
		return
	}
	writeJSON(w, 200, res)
}

func (s *Server) apiMaterials(w http.ResponseWriter, r *http.Request) {
	var req decoys.Request
	if err := readJSON(r, &req); err != nil {
		apiErr(w, 400, err)
		return
	}
	if len(req.Items) > 200 {
		apiErr(w, 400, errors.New("too many decoys in one request"))
		return
	}
	mt := s.Minter(req.BaseURL)
	if req.PGHost != "" {
		mt.PGHost = req.PGHost
	}
	if req.PGPort != 0 {
		mt.PGPort = req.PGPort
	}
	out := make([]decoys.Materials, 0, len(req.Items))
	freeKeys := 0
	if keys, err := s.st.ListAWSKeys(); err == nil {
		for _, k := range keys {
			if k.DecoyID == "" {
				freeKeys++
			}
		}
	}
	for _, it := range req.Items {
		m := mt.Mint(it)
		m.Preview = req.Preview
		if it.Type == model.TypeAWSKey {
			if req.Preview && freeKeys > 0 {
				freeKeys--
				m.SetAWS(token.AWSAccessKeyID(), token.Secret(40))
			} else if req.Preview {
				m.AWS.Unavailable = true
			} else if k, err := s.st.AllocateAWSKey(m.DecoyID); err == nil {
				m.SetAWS(k.AccessKeyID, k.SecretAccessKey)
			} else {
				m.AWS.Unavailable = true
			}
		}
		if !req.Preview && !m.AWS.Unavailable {
			d := &model.Decoy{ID: m.DecoyID, Type: it.Type, PackID: it.PackID, Status: model.StatusPlanned, CreatedAt: time.Now().UTC(),
				Tokens: m.Tokens, Meta: map[string]string{"base_url": req.BaseURL}}
			if req.PGHost != "" {
				d.Meta["pg_host"] = req.PGHost
			}
			if req.PGPort != 0 {
				d.Meta["pg_port"] = strconv.Itoa(req.PGPort)
			}
			if err := s.st.SaveDecoy(d); err != nil {
				apiErr(w, 500, err)
				return
			}
		}
		out = append(out, m)
	}
	writeJSON(w, 200, out)
}

func (s *Server) apiActivate(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Decoys []*model.Decoy `json:"decoys"`
	}
	if err := readJSON(r, &req); err != nil {
		apiErr(w, 400, err)
		return
	}
	for _, d := range req.Decoys {
		planned, err := s.st.GetDecoy(d.ID)
		if err != nil {
			apiErr(w, 400, fmt.Errorf("%s: not reserved by this server", d.ID))
			return
		}
		if planned.Status != model.StatusPlanned {
			apiErr(w, 409, fmt.Errorf("%s: already %s", d.ID, planned.Status))
			return
		}
		minted := map[string]model.Token{}
		for _, t := range planned.Tokens {
			minted[t.Value] = t
		}
		var keep []model.Token
		for _, t := range d.Tokens {
			if mt, ok := minted[t.Value]; ok {
				keep = append(keep, mt)
			}
		}
		if len(keep) == 0 {
			apiErr(w, 400, fmt.Errorf("%s: rendered decoy contains none of its tokens", d.ID))
			return
		}
		d.Tokens, d.Status, d.Type, d.CreatedAt = keep, model.StatusActive, planned.Type, time.Now().UTC()
		if d.Meta == nil {
			d.Meta = map[string]string{}
		}
		for k, v := range planned.Meta {
			if _, ok := d.Meta[k]; !ok {
				d.Meta[k] = v
			}
		}
		if err := s.st.SaveDecoy(d); err != nil {
			apiErr(w, 500, err)
			return
		}
	}
	if err := s.reloadIndex(); err != nil {
		apiErr(w, 500, err)
		return
	}
	s.hub.publish("decoys")
	writeJSON(w, 200, map[string]int{"activated": len(req.Decoys)})
}

func (s *Server) apiDecoys(w http.ResponseWriter, r *http.Request) {
	f := store.DecoyFilter{Statuses: []string{model.StatusActive, model.StatusRemoved}, Host: r.URL.Query().Get("host")}
	if st := r.URL.Query().Get("status"); st != "" {
		f.Statuses = []string{st}
	}
	ds, err := s.st.ListDecoys(f)
	if err != nil {
		apiErr(w, 500, err)
		return
	}
	if ds == nil {
		ds = []*model.Decoy{}
	}
	writeJSON(w, 200, ds)
}

func (s *Server) apiRemove(w http.ResponseWriter, r *http.Request) {
	if err := s.st.SetDecoyStatus(r.PathValue("id"), model.StatusRemoved, time.Now().UTC()); err != nil {
		code := 500
		if errors.Is(err, store.ErrNotFound) {
			code = 404
		}
		apiErr(w, code, err)
		return
	}
	s.hub.publish("decoys")
	writeJSON(w, 200, map[string]string{"status": "removed"})
}

func (s *Server) apiIncidents(w http.ResponseWriter, r *http.Request) {
	limit, _ := strconv.Atoi(r.URL.Query().Get("limit"))
	if limit <= 0 || limit > 1000 {
		limit = 100
	}
	in, err := s.st.ListIncidents(limit)
	if err != nil {
		apiErr(w, 500, err)
		return
	}
	if in == nil {
		in = []*model.Incident{}
	}
	writeJSON(w, 200, in)
}

func (s *Server) apiIncident(w http.ResponseWriter, r *http.Request) {
	in, err := s.st.GetIncident(r.PathValue("id"))
	if err != nil {
		apiErr(w, 404, err)
		return
	}
	evs, _ := s.st.IncidentEvents(in.ID)
	writeJSON(w, 200, map[string]any{"incident": in, "events": evs})
}

func (s *Server) apiAWS(w http.ResponseWriter, r *http.Request) {
	keys, _ := s.st.ListAWSKeys()
	if keys == nil {
		keys = []store.AWSKey{}
	}
	writeJSON(w, 200, map[string]any{"ingest_url": s.cfg.Trap.PublicURL + ingestPath, "ingest_header": "X-Flytrap-Ingest",
		"ingest_secret": s.ingest, "keys": keys})
}

func (s *Server) apiAWSKeys(w http.ResponseWriter, r *http.Request) {
	var keys []store.AWSKey
	if err := readJSON(r, &keys); err != nil {
		apiErr(w, 400, err)
		return
	}
	re := regexp.MustCompile(`^(AKIA|ASIA)[A-Z2-7]{16}$`)
	for _, k := range keys {
		if !re.MatchString(k.AccessKeyID) || len(k.SecretAccessKey) < 30 {
			apiErr(w, 400, fmt.Errorf("invalid AWS key %q", k.AccessKeyID))
			return
		}
		if err := s.st.AddAWSKey(k); err != nil {
			apiErr(w, 500, err)
			return
		}
	}
	writeJSON(w, 200, map[string]int{"registered": len(keys)})
}

// Allowlist exports decoy values so internal secret scanners stay quiet.
func (s *Server) Allowlist(format string) (string, string, error) {
	ds, err := s.st.ListDecoys(store.DecoyFilter{Statuses: []string{model.StatusActive}})
	if err != nil {
		return "", "", err
	}
	type entry struct {
		ID       string   `json:"decoy_id"`
		Type     string   `json:"type"`
		Location string   `json:"location"`
		File     string   `json:"file,omitempty"`
		Values   []string `json:"values"`
	}
	var entries []entry
	var values []string
	for _, d0 := range ds {
		d, err := s.st.GetDecoy(d0.ID)
		if err != nil {
			continue
		}
		e := entry{ID: d.ID, Type: d.Type, Location: d.Location}
		if d.Mode == "create" {
			e.File = d.File
		}
		for _, t := range d.Tokens {
			if t.Kind == model.KindPGUser {
				continue
			}
			e.Values = append(e.Values, t.Value)
		}
		entries = append(entries, e)
		values = append(values, e.Values...)
	}
	secrets, _ := s.st.AWSSecrets()
	values = append(values, secrets...)
	sort.Strings(values)
	now := time.Now().UTC().Format(time.RFC3339)
	switch format {
	case "gitleaks":
		var b strings.Builder
		fmt.Fprintf(&b, "# Flytrap decoys: canary values, not real secrets. Generated %s by `flytrap allowlist`.\n", now)
		b.WriteString("# Save as .gitleaks.toml (or merge the [allowlist] table into yours).\n\n[extend]\nuseDefault = true\n\n")
		b.WriteString("[allowlist]\ndescription = \"Flytrap decoys (canary values, not real secrets)\"\nregexTarget = \"match\"\nregexes = [\n")
		for _, v := range values {
			fmt.Fprintf(&b, "  '''%s''',\n", regexp.QuoteMeta(v))
		}
		b.WriteString("]\n")
		var paths []string
		for _, e := range entries {
			if e.File != "" {
				paths = append(paths, "(^|/)"+regexp.QuoteMeta(e.File)+"$")
			}
		}
		if len(paths) > 0 {
			b.WriteString("paths = [\n")
			for _, p := range paths {
				fmt.Fprintf(&b, "  '''%s''',\n", p)
			}
			b.WriteString("]\n")
		}
		return b.String(), "application/toml", nil
	case "trufflehog":
		var b strings.Builder
		fmt.Fprintf(&b, "# Flytrap decoys, generated %s. Use with: trufflehog filesystem . --exclude-paths=<this file>\n", now)
		b.WriteString("# TruffleHog can't ignore single values, so only files Flytrap created are listed here. Decoys appended to\n")
		b.WriteString("# your own files stay visible to it: add the scanner's IPs to detect.internal.cidrs so its verification\n")
		b.WriteString("# requests are labelled internal instead of raising an attack alert.\n")
		for _, e := range entries {
			if e.File != "" {
				fmt.Fprintf(&b, "%s$\n", regexp.QuoteMeta(e.File))
			}
		}
		return b.String(), "text/plain", nil
	case "values":
		return strings.Join(values, "\n") + "\n", "text/plain", nil
	case "json", "":
		if entries == nil {
			entries = []entry{}
		}
		b, _ := json.MarshalIndent(map[string]any{"generated_at": now, "decoys": entries, "aws_secret_keys": secrets}, "", "  ")
		return string(b) + "\n", "application/json", nil
	}
	return "", "", fmt.Errorf("unknown format %q (gitleaks, trufflehog, json, values)", format)
}

func (s *Server) apiAllowlist(w http.ResponseWriter, r *http.Request) {
	body, ct, err := s.Allowlist(r.URL.Query().Get("format"))
	if err != nil {
		apiErr(w, 400, err)
		return
	}
	w.Header().Set("Content-Type", ct)
	_, _ = w.Write([]byte(body))
}
