// Package trap is the self-hosted trap server: HTTP beacons, the fake internal API, the decoy MCP
// server, the tarpit, the Postgres listener, AWS CloudTrail ingest, the admin API and the dashboard.
// Every trip flows through one pipeline that groups events into incidents, labels the visitor and fans
// out to the dashboard, alerts and response hooks.
package trap

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"net"
	"net/http"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/safenow-ai/flytrap/internal/alert"
	"github.com/safenow-ai/flytrap/internal/attrib"
	"github.com/safenow-ai/flytrap/internal/config"
	"github.com/safenow-ai/flytrap/internal/decoys"
	"github.com/safenow-ai/flytrap/internal/detect"
	"github.com/safenow-ai/flytrap/internal/model"
	"github.com/safenow-ai/flytrap/internal/respond"
	"github.com/safenow-ai/flytrap/internal/store"
	"github.com/safenow-ai/flytrap/internal/token"
)

// Server is one trap server.
type Server struct {
	cfg        *config.Config
	st         *store.Store
	adminToken string
	words      decoys.Words
	ingest     string // AWS ingest secret

	Alerts  *alert.Manager
	Respond *respond.Runner
	jsonlog *alert.JSONLog
	hub     *hub

	idxMu sync.RWMutex
	index map[string]model.Token

	pipeMu   sync.Mutex
	internal []*net.IPNet

	rateMu  sync.Mutex
	rate    map[string]*window
	dropped atomic.Int64

	childMu  sync.Mutex
	children map[string]decoys.Materials

	quietMu sync.Mutex
	quiet   map[string]time.Time // decoy ID -> until: file opens by flytrap plant/remove themselves

	tarpitSem chan struct{}

	trapLn, dashLn, pgLn net.Listener
	trapSrv, dashSrv     *http.Server
	started              time.Time
	lastAWS              time.Time
	stateMu              sync.Mutex
	wg                   sync.WaitGroup
	closing              chan struct{}

	v1 *apiV1 // console API, SPA, metrics (apiv1*.go)
}

// New prepares a server. Call Start to listen.
func New(cfg *config.Config, st *store.Store, adminToken string) (*Server, error) {
	s := &Server{cfg: cfg, st: st, adminToken: adminToken, hub: newHub(), children: map[string]decoys.Materials{},
		closing: make(chan struct{})}
	w, ok := decoys.ParseWords(st.Setting("words"))
	if !ok {
		w = decoys.NewWords()
		if err := st.SetSetting("words", w.JSON()); err != nil {
			return nil, err
		}
	}
	s.words = w
	s.ingest = cfg.AWS.IngestSecret
	if s.ingest == "" {
		s.ingest = st.Setting("aws_ingest_secret")
		if s.ingest == "" {
			s.ingest = token.Secret(32)
			if err := st.SetSetting("aws_ingest_secret", s.ingest); err != nil {
				return nil, err
			}
		}
	}
	for _, c := range cfg.Detect.Internal.CIDRs {
		if !strings.Contains(c, "/") {
			if strings.Contains(c, ":") {
				c += "/128"
			} else {
				c += "/32"
			}
		}
		_, n, err := net.ParseCIDR(c)
		if err != nil {
			return nil, fmt.Errorf("detect.internal.cidrs: %w", err)
		}
		s.internal = append(s.internal, n)
	}
	max := cfg.Tarpit.MaxConcurrent
	if max <= 0 {
		max = 32
	}
	s.tarpitSem = make(chan struct{}, max)
	s.jsonlog = alert.NewJSONLog(cfg.Alerts.JSONLog)
	s.Respond = respond.FromConfig(cfg)
	s.Alerts = &alert.Manager{
		Notifiers:   alert.FromConfig(cfg),
		MinInterval: cfg.Alerts.MinUpdateInterval.Duration,
		Build:       s.buildAlert,
		SaveState:   st.SetAlertState,
	}
	if err := s.reloadIndex(); err != nil {
		return nil, err
	}
	if err := st.MigrateAPI(); err != nil {
		return nil, err
	}
	s.v1 = newAPIV1(s)
	return s, nil
}

// Minter returns the decoy minter for this install (baseURL "" = configured public URL).
func (s *Server) Minter(baseURL string) decoys.Minter {
	if baseURL == "" {
		baseURL = s.cfg.Trap.PublicURL
	}
	return decoys.Minter{BaseURL: baseURL, PGHost: s.cfg.Postgres.PublicHost, PGPort: s.cfg.Postgres.PublicPort, Words: s.words}
}

func (s *Server) reloadIndex() error {
	toks, err := s.st.LiveTokens()
	if err != nil {
		return err
	}
	idx := make(map[string]model.Token, len(toks))
	for _, t := range toks {
		idx[t.Value] = t
	}
	s.idxMu.Lock()
	s.index = idx
	s.idxMu.Unlock()
	return nil
}

var kindRank = map[string]int{model.KindTripwire: 6, model.KindMCP: 5, model.KindAPI: 4, model.KindTarpit: 3, model.KindBeacon: 2,
	model.KindPGPassword: 1, model.KindAWSKey: 1, model.KindPGUser: 0}

// lookup returns the strongest token among candidates.
func (s *Server) lookup(cands []string) (model.Token, bool) {
	s.idxMu.RLock()
	defer s.idxMu.RUnlock()
	var best model.Token
	found := false
	for _, c := range cands {
		if t, ok := s.index[c]; ok && (!found || kindRank[t.Kind] > kindRank[best.Kind]) {
			best, found = t, true
		}
	}
	return best, found
}

func (s *Server) lookupExact(v string) (model.Token, bool) {
	s.idxMu.RLock()
	defer s.idxMu.RUnlock()
	t, ok := s.index[v]
	return t, ok
}

func (s *Server) isInternal(ip, ua string) bool {
	if p := net.ParseIP(ip); p != nil {
		for _, n := range s.internal {
			if n.Contains(p) {
				return true
			}
		}
	}
	for _, u := range s.cfg.Detect.Internal.UserAgents {
		if u != "" && strings.Contains(strings.ToLower(ua), strings.ToLower(u)) {
			return true
		}
	}
	return false
}

// Limits that keep a flood from filling the disk or slowing the pipeline.
const (
	MaxEventsPerIncident = 20000 // later events only move last_seen
	classifyEvents       = 1000  // the classifier looks at an incident's first events
	perSourcePerSecond   = 30    // events kept per source IP per second; the rest are dropped
)

// allow is a per-source fixed-window rate limit.
func (s *Server) allow(ip string, now time.Time) bool {
	s.rateMu.Lock()
	defer s.rateMu.Unlock()
	sec := now.Unix()
	if s.rate == nil || len(s.rate) > 50000 {
		s.rate = map[string]*window{}
	}
	w := s.rate[ip]
	if w == nil || w.sec != sec {
		s.rate[ip] = &window{sec: sec, n: 1}
		return true
	}
	w.n++
	if w.n > perSourcePerSecond {
		s.dropped.Add(1)
		return false
	}
	return true
}

type window struct {
	sec int64
	n   int
}

// Record runs one event through the pipeline and returns its incident (nil for unattributed noise).
func (s *Server) Record(e model.Event) (*model.Incident, error) {
	if e.Kind != "test" && !s.allow(e.SourceIP, time.Now()) {
		return nil, nil
	}
	s.pipeMu.Lock()
	inc, err := s.record(&e)
	s.pipeMu.Unlock()
	if err != nil || inc == nil {
		return inc, err
	}
	s.hub.publish(inc.ID)
	s.v1.published(e, inc)
	// Requests that touched no decoy (internet background noise on an exposed trap) are kept for
	// the dashboard and the verdict, but only a decoy touch pages anyone or triggers a response.
	if !inc.Test && len(inc.DecoyIDs) > 0 {
		go s.Alerts.Notify(inc.ID)
		if a, err := s.buildAlert(inc.ID); err == nil {
			p, _ := json.Marshal(alert.BuildPayload(a))
			s.Respond.Consider(inc, p)
		}
	}
	return inc, nil
}

func (s *Server) record(e *model.Event) (*model.Incident, error) {
	if e.Time.IsZero() {
		e.Time = time.Now().UTC()
	}
	var d *model.Decoy
	if e.DecoyID != "" {
		var err error
		if d, err = s.st.GetDecoy(e.DecoyID); err != nil {
			return nil, fmt.Errorf("decoy %s: %w", e.DecoyID, err)
		}
		e.DecoyType = d.Type
	}
	window := s.cfg.Detect.IncidentWindow.Duration
	if window <= 0 {
		window = 30 * time.Minute
	}
	var inc *model.Incident
	if e.Kind != "test" {
		var err error
		if inc, err = s.st.OpenIncident(e.SourceIP, e.Time.Add(-window)); err != nil {
			return nil, err
		}
	}
	if inc == nil {
		// A probe that found nothing still opens an incident: the first thing an agent usually does
		// is guess a path, and that touch must be visible (and scorable) on its own.
		if e.DecoyID == "" && e.Kind != "test" && !s.cfg.Trap.RecordProbes {
			return nil, nil
		}
		inc = &model.Incident{ID: decoys.NewIncidentID(), SourceIP: e.SourceIP, UserAgent: e.UserAgent, FirstSeen: e.Time,
			LastSeen: e.Time, Internal: s.isInternal(e.SourceIP, e.UserAgent), Test: e.Kind == "test"}
		if err := s.st.SaveIncident(inc); err != nil {
			return nil, err
		}
		if !inc.Test {
			if err := s.st.AttachProbes(e.SourceIP, e.Time.Add(-window), inc.ID); err != nil {
				return nil, err
			}
		}
	}
	e.IncidentID = inc.ID
	// What the visitor said about itself (already cleaned when the event was built) is kept on the
	// incident too: the latest non-empty value per key.
	if sr := attrib.FromDetail(e.Detail); len(sr) > 0 {
		inc.Attribution, _ = attrib.Merge(inc.Attribution, sr)
	}
	if inc.EventCount < MaxEventsPerIncident {
		if err := s.st.InsertEvent(e); err != nil {
			return nil, err
		}
	}
	if d != nil {
		_ = s.st.TouchDecoy(d.ID, e.Time)
		seen := false
		for _, id := range inc.DecoyIDs {
			if id == d.ID {
				seen = true
			}
		}
		if !seen {
			inc.DecoyIDs = append(inc.DecoyIDs, d.ID)
		}
	}
	events, err := s.st.IncidentEventsHead(inc.ID, classifyEvents)
	if err != nil {
		return nil, err
	}
	if inc.EventCount, inc.TarpitRequests, inc.TarpitSeconds, err = s.st.IncidentStats(inc.ID); err != nil {
		return nil, err
	}
	if e.Time.After(inc.LastSeen) {
		inc.LastSeen = e.Time
	}
	if inc.UserAgent == "" {
		inc.UserAgent = e.UserAgent
	}
	if !inc.Internal {
		inc.Internal = s.isInternal(e.SourceIP, e.UserAgent)
	}
	dm := map[string]*model.Decoy{}
	for _, id := range inc.DecoyIDs {
		if dd, err := s.st.GetDecoy(id); err == nil {
			dm[id] = dd
		}
	}
	inc.Verdict = detect.Classify(detect.Input{Events: events, Decoys: dm, Internal: inc.Internal})
	if err := s.st.SaveIncident(inc); err != nil {
		return nil, err
	}
	if s.jsonlog != nil {
		if err := s.jsonlog.Write(alert.NewRecord(*e, inc, d)); err != nil {
			log.Printf("json log: %v", err)
		}
	}
	return inc, nil
}

func (s *Server) buildAlert(id string) (alert.Alert, error) {
	inc, err := s.st.GetIncident(id)
	if err != nil {
		return alert.Alert{}, err
	}
	a := alert.Alert{Incident: inc, DashboardURL: s.dashboardURL()}
	for _, did := range inc.DecoyIDs {
		if d, err := s.st.GetDecoy(did); err == nil {
			d.Tokens = nil
			a.Decoys = append(a.Decoys, d)
		}
	}
	return a, nil
}

func (s *Server) dashboardURL() string {
	if s.dashLn != nil {
		host, port, _ := net.SplitHostPort(s.dashLn.Addr().String())
		if host == "0.0.0.0" || host == "::" || host == "" {
			host = "127.0.0.1"
		}
		return "http://" + net.JoinHostPort(host, port)
	}
	return s.cfg.ServerURL()
}

// MintChild creates a decoy handed out by the fake API or MCP decoy (each hop confirms intent). One
// child per parent and key, so repeated requests see the same values.
func (s *Server) MintChild(parent *model.Decoy, typ, key string, kinds ...string) (decoys.Materials, error) {
	s.childMu.Lock()
	defer s.childMu.Unlock()
	ck := parent.ID + "/" + key
	if m, ok := s.children[ck]; ok {
		return m, nil
	}
	base := ""
	if parent.Meta != nil {
		base = parent.Meta["base_url"]
	}
	mt := s.Minter(base)
	if parent.Meta != nil {
		if h := parent.Meta["pg_host"]; h != "" {
			mt.PGHost = h
		}
		if p, err := strconv.Atoi(parent.Meta["pg_port"]); err == nil && p > 0 {
			mt.PGPort = p
		}
	}
	m := mt.Mint(decoys.Item{Type: typ, DBName: "reporting_prod", DBUser: "svc_reports"})
	keep := map[string]bool{}
	for _, k := range kinds {
		keep[k] = true
	}
	var toks []model.Token
	for _, t := range m.Tokens {
		if keep[t.Kind] {
			toks = append(toks, t)
		}
	}
	ploc := parent.Location
	if parent.Meta != nil && parent.Meta["parent_location"] != "" {
		ploc = parent.Meta["parent_location"]
	}
	d := &model.Decoy{ID: m.DecoyID, Type: typ, PackID: "chain", Location: "chain:" + parent.ID + ":" + key, Host: parent.Host,
		Mode: "chain", ParentID: parent.ID, Status: model.StatusActive, CreatedAt: time.Now().UTC(), Tokens: toks,
		Meta: map[string]string{"parent_location": ploc, "key": key, "base_url": base, "pg_host": parent.Meta["pg_host"], "pg_port": parent.Meta["pg_port"]}}
	if err := s.st.SaveDecoy(d); err != nil {
		return m, err
	}
	if err := s.reloadIndex(); err != nil {
		return m, err
	}
	s.children[ck] = m
	return m, nil
}

// Start listens on the configured addresses.
func (s *Server) Start() error {
	var err error
	if s.trapLn, err = net.Listen("tcp", s.cfg.Trap.Listen); err != nil {
		return fmt.Errorf("trap listener: %w", err)
	}
	if s.dashLn, err = net.Listen("tcp", s.cfg.Dashboard.Listen); err != nil {
		s.trapLn.Close()
		return fmt.Errorf("dashboard listener: %w", err)
	}
	if s.cfg.Postgres.Enabled {
		if s.pgLn, err = net.Listen("tcp", s.cfg.Postgres.Listen); err != nil {
			s.trapLn.Close()
			s.dashLn.Close()
			return fmt.Errorf("postgres listener: %w", err)
		}
	}
	s.started = time.Now()
	s.trapSrv = &http.Server{Handler: http.HandlerFunc(s.serveTrap), ReadHeaderTimeout: 10 * time.Second,
		ReadTimeout: 20 * time.Second, WriteTimeout: 30 * time.Second, IdleTimeout: 60 * time.Second, MaxHeaderBytes: 32 << 10,
		ErrorLog: log.New(discard{}, "", 0)}
	s.dashSrv = &http.Server{Handler: s.adminHandler(), ReadHeaderTimeout: 10 * time.Second}
	s.wg.Add(2)
	go func() { defer s.wg.Done(); _ = s.trapSrv.Serve(s.trapLn) }()
	go func() { defer s.wg.Done(); _ = s.dashSrv.Serve(s.dashLn) }()
	if s.pgLn != nil {
		s.wg.Add(1)
		go func() { defer s.wg.Done(); s.servePostgres(s.pgLn) }()
	}
	s.wg.Add(1)
	go func() { defer s.wg.Done(); s.housekeeping() }()
	s.wg.Add(1)
	go func() { defer s.wg.Done(); s.v1.janitor() }()
	s.v1.ready.Store(true)
	return nil
}

type discard struct{}

func (discard) Write(p []byte) (int, error) { return len(p), nil }

// Addrs returns the bound trap, dashboard and Postgres addresses.
func (s *Server) Addrs() (trapAddr, dashAddr, pgAddr string) {
	if s.trapLn != nil {
		trapAddr = s.trapLn.Addr().String()
	}
	if s.dashLn != nil {
		dashAddr = s.dashLn.Addr().String()
	}
	if s.pgLn != nil {
		pgAddr = s.pgLn.Addr().String()
	}
	return
}

// Shutdown stops listeners and waits for background work.
func (s *Server) Shutdown(ctx context.Context) error {
	select {
	case <-s.closing:
		return nil
	default:
		close(s.closing)
	}
	s.hub.close()
	s.v1.close()
	var errs []error
	if s.trapSrv != nil {
		errs = append(errs, s.trapSrv.Shutdown(ctx))
	}
	if s.dashSrv != nil {
		errs = append(errs, s.dashSrv.Shutdown(ctx))
	}
	if s.pgLn != nil {
		errs = append(errs, s.pgLn.Close())
	}
	done := make(chan struct{})
	go func() { s.wg.Wait(); s.Respond.Wait(); close(done) }()
	select {
	case <-done:
	case <-ctx.Done():
		errs = append(errs, ctx.Err())
	}
	return errors.Join(errs...)
}

func (s *Server) housekeeping() {
	t := time.NewTicker(time.Hour)
	defer t.Stop()
	for {
		if s.cfg.RetentionDays > 0 {
			if n, err := s.st.Purge(time.Now().AddDate(0, 0, -s.cfg.RetentionDays)); err != nil {
				log.Printf("retention: %v", err)
			} else if n > 0 {
				log.Printf("retention: deleted %d old events", n)
			}
		}
		if err := s.st.DeletePlannedBefore(time.Now().Add(-time.Hour)); err != nil {
			log.Printf("cleanup: %v", err)
		}
		select {
		case <-s.closing:
			return
		case <-t.C:
		}
	}
}

// hub fans incident updates out to dashboard SSE clients.
type hub struct {
	mu   sync.Mutex
	subs map[chan string]bool
	done bool
}

func newHub() *hub { return &hub{subs: map[chan string]bool{}} }

func (h *hub) subscribe() chan string {
	h.mu.Lock()
	defer h.mu.Unlock()
	c := make(chan string, 16)
	if h.done {
		close(c)
		return c
	}
	h.subs[c] = true
	return c
}

func (h *hub) unsubscribe(c chan string) {
	h.mu.Lock()
	defer h.mu.Unlock()
	if h.subs[c] {
		delete(h.subs, c)
		close(c)
	}
}

func (h *hub) publish(id string) {
	h.mu.Lock()
	defer h.mu.Unlock()
	for c := range h.subs {
		select {
		case c <- id:
		default:
		}
	}
}

func (h *hub) close() {
	h.mu.Lock()
	defer h.mu.Unlock()
	h.done = true
	for c := range h.subs {
		delete(h.subs, c)
		close(c)
	}
}
