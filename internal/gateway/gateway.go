// Package gateway is `flytrap gateway`: a streaming reverse proxy in front of an HTTP app that
// tracks client sessions, runs the rules engine on every request, answers with decoys where the app
// itself has nothing (404) and applies the misdirect, tarpit, block and skip actions.
//
// It fails open: if the rules engine panics or errors, or the trap server is unreachable, requests go
// to the app unchanged. It never answers in the app's place except where the app answered 404, for
// paths the operator gave to Flytrap (claim_paths), or for a session a rule flagged.
package gateway

import (
	"context"
	"crypto/rand"
	"errors"
	"fmt"
	"io"
	"log"
	"math/big"
	"net"
	"net/http"
	"net/http/httputil"
	"net/url"
	"os"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/safenow-ai/flytrap/internal/attrib"
	"github.com/safenow-ai/flytrap/internal/config"
	"github.com/safenow-ai/flytrap/internal/metrics"
	"github.com/safenow-ai/flytrap/internal/model"
	"github.com/safenow-ai/flytrap/internal/rules"
	"github.com/safenow-ai/flytrap/internal/trap"
	"github.com/safenow-ai/flytrap/internal/version"
)

// Event kinds the gateway records.
const (
	KindVirtualDecoy = "virtual-decoy"
	KindRuleHit      = rules.KindRuleHit
)

// Options configure a gateway.
type Options struct {
	Config config.Gateway
	// Tarpit delays (from the trap's tarpit config). MaxConcurrent caps simultaneous delays when
	// TarpitSlot is nil.
	TarpitMin, TarpitMax time.Duration
	TarpitMaxConcurrent  int
	// TarpitSlot shares the trap server's concurrency cap when the gateway runs in-process.
	TarpitSlot func() (release func(), ok bool)
	// Engine is the rules engine (nil: no rules, decoy routes only).
	Engine rules.Engine
	// Backend records events and mints decoys (nil: nothing is recorded and no decoys are served).
	Backend Backend
	// Mode is reported to the console: in-process (flytrap up) or remote (flytrap gateway).
	Mode string
	// Decoys overrides the decoy routes (nil: DefaultDecoys, filtered by Config.DecoyRoutes).
	Decoys []DecoySpec
	// Logf logs (default log.Printf). The gateway rate-limits its own repeated messages.
	Logf func(format string, args ...any)
}

type route struct {
	host    string
	target  *url.URL
	healthy atomic.Bool
	lastErr atomic.Value // string
}

// Gateway is one running gateway.
type Gateway struct {
	opts     Options
	cfg      config.Gateway
	id       string
	routes   map[string]*route
	def      *route
	all      []*route
	trusted  []*net.IPNet
	maxBody  int64
	proxy    *httputil.ReverseProxy
	sessions *tracker
	m        *gwMetrics
	rep      *reporter
	recorder *rules.Recorder
	sem      chan struct{}
	specs    []DecoySpec

	decoys      atomic.Pointer[routeSet]
	misdirect   atomic.Pointer[virtualDecoy]
	breadcrumbs atomic.Pointer[crumbs]

	srv, admin   *http.Server
	ln, adminLn  net.Listener
	started      time.Time
	stop         chan struct{}
	wg           sync.WaitGroup
	shutdownOnce sync.Once

	logMu   sync.Mutex
	lastLog map[string]time.Time
}

type crumbs struct {
	robots []string // Disallow paths
	html   string   // comment
}

// New builds a gateway from config. Call Start to listen, or use it as an http.Handler.
func New(o Options) (*Gateway, error) {
	cfg := o.Config
	if !cfg.Configured() {
		return nil, errors.New("gateway: no upstream configured (gateway.upstream or gateway.routes)")
	}
	if err := cfg.Validate(); err != nil {
		return nil, err
	}
	g := &Gateway{opts: o, cfg: cfg, routes: map[string]*route{}, stop: make(chan struct{}), lastLog: map[string]time.Time{}}
	g.id = cfg.ID
	if g.id == "" {
		h, _ := os.Hostname()
		g.id = "gw-" + h
	}
	if o.Mode == "" {
		g.opts.Mode = "remote"
	}
	mk := func(host, up string) *route {
		u, _ := url.Parse(up)
		rt := &route{host: host, target: u}
		rt.healthy.Store(true)
		rt.lastErr.Store("")
		g.all = append(g.all, rt)
		return rt
	}
	if cfg.Upstream != "" {
		g.def = mk("", cfg.Upstream)
	}
	for _, r := range cfg.Routes {
		g.routes[strings.ToLower(r.Host)] = mk(strings.ToLower(r.Host), r.Upstream)
	}
	for _, c := range cfg.TrustedProxies {
		n, _ := config.ParseCIDR(c)
		g.trusted = append(g.trusted, n)
	}
	g.maxBody = cfg.MaxBodyBytes
	if g.maxBody == 0 {
		g.maxBody = 32 << 20
	}
	g.sessions = newTracker(cfg.Sessions.Max, cfg.Sessions.TTL.Duration)
	g.m = newMetrics(g)
	g.rep = newReporter(g)
	g.recorder = rules.NewRecorder()
	if o.TarpitSlot == nil {
		n := o.TarpitMaxConcurrent
		if n <= 0 {
			n = 32
		}
		g.sem = make(chan struct{}, n)
	}
	g.specs = o.Decoys
	if g.specs == nil {
		for _, sp := range DefaultDecoys {
			if len(cfg.DecoyRoutes) == 0 || contains(cfg.DecoyRoutes, sp.Route) {
				g.specs = append(g.specs, sp)
			}
		}
	}
	tr := &http.Transport{
		Proxy:                 nil,
		DialContext:           (&net.Dialer{Timeout: orDefault(cfg.Timeouts.UpstreamDial.Duration, 5*time.Second), KeepAlive: 30 * time.Second}).DialContext,
		ForceAttemptHTTP2:     true,
		MaxIdleConns:          1024,
		MaxIdleConnsPerHost:   256,
		IdleConnTimeout:       90 * time.Second,
		TLSHandshakeTimeout:   10 * time.Second,
		ExpectContinueTimeout: time.Second,
		ResponseHeaderTimeout: orDefault(cfg.Timeouts.UpstreamHeader.Duration, 60*time.Second),
		DisableCompression:    true, // pass bodies through exactly as the app sent them
	}
	g.proxy = &httputil.ReverseProxy{
		Rewrite:        g.rewrite,
		Transport:      timedTransport{tr},
		ModifyResponse: g.modifyResponse,
		ErrorHandler:   g.errorHandler,
		BufferPool:     bufferPool{},
		ErrorLog:       log.New(io.Discard, "", 0),
	}
	return g, nil
}

func contains(list []string, s string) bool {
	for _, x := range list {
		if x == s {
			return true
		}
	}
	return false
}

func orDefault(d, def time.Duration) time.Duration {
	if d <= 0 {
		return def
	}
	return d
}

// ID is the instance ID reported to the console.
func (g *Gateway) ID() string { return g.id }

// WriteMetrics writes the gateway's Prometheus metrics (for the trap's /metrics in-process).
func (g *Gateway) WriteMetrics(w io.Writer) { g.m.reg.Write(w) }

func (g *Gateway) logf(format string, args ...any) {
	g.logMu.Lock()
	if time.Since(g.lastLog[format]) < time.Minute {
		g.logMu.Unlock()
		return
	}
	g.lastLog[format] = time.Now()
	g.logMu.Unlock()
	if g.opts.Logf != nil {
		g.opts.Logf(format, args...)
	} else {
		log.Printf(format, args...)
	}
}

// ---- lifecycle ----

// Start listens on gateway.listen (and admin_listen when set) and starts background work.
func (g *Gateway) Start() error {
	ln, err := net.Listen("tcp", g.cfg.Listen)
	if err != nil {
		return fmt.Errorf("gateway listener: %w", err)
	}
	return g.Serve(ln)
}

// Serve runs the gateway on a listener (tests use this with 127.0.0.1:0).
func (g *Gateway) Serve(ln net.Listener) error {
	g.ln = ln
	if g.cfg.AdminListen != "" {
		aln, err := net.Listen("tcp", g.cfg.AdminListen)
		if err != nil {
			ln.Close()
			return fmt.Errorf("gateway admin listener: %w", err)
		}
		g.adminLn = aln
	}
	g.started = time.Now()
	g.srv = &http.Server{Handler: g, ReadHeaderTimeout: orDefault(g.cfg.Timeouts.ReadHeader.Duration, 10*time.Second),
		IdleTimeout: orDefault(g.cfg.Timeouts.Idle.Duration, 120*time.Second), ErrorLog: log.New(io.Discard, "", 0)}
	g.wg.Add(1)
	go func() { defer g.wg.Done(); _ = g.srv.Serve(ln) }()
	if g.adminLn != nil {
		g.admin = &http.Server{Handler: g.AdminHandler(), ReadHeaderTimeout: 10 * time.Second}
		g.wg.Add(1)
		go func() { defer g.wg.Done(); _ = g.admin.Serve(g.adminLn) }()
	}
	g.StartBackground()
	return nil
}

// StartBackground starts the reporter, upstream health checks and decoy setup without listening
// (for tests that call ServeHTTP directly).
func (g *Gateway) StartBackground() {
	if g.started.IsZero() {
		g.started = time.Now()
	}
	g.wg.Add(3)
	go func() { defer g.wg.Done(); g.rep.run(g.stop) }()
	go func() { defer g.wg.Done(); g.healthLoop() }()
	go func() { defer g.wg.Done(); g.decoyLoop() }()
}

// Addr is the proxy's bound address.
func (g *Gateway) Addr() string {
	if g.ln == nil {
		return ""
	}
	return g.ln.Addr().String()
}

// AdminAddr is the admin listener's bound address ("" when not listening).
func (g *Gateway) AdminAddr() string {
	if g.adminLn == nil {
		return ""
	}
	return g.adminLn.Addr().String()
}

// Shutdown stops listening, flushes pending events and waits for background work.
func (g *Gateway) Shutdown(ctx context.Context) error {
	var errs []error
	g.shutdownOnce.Do(func() {
		if g.srv != nil {
			errs = append(errs, g.srv.Shutdown(ctx))
		}
		if g.admin != nil {
			errs = append(errs, g.admin.Shutdown(ctx))
		}
		close(g.stop)
		done := make(chan struct{})
		go func() { g.wg.Wait(); close(done) }()
		select {
		case <-done:
		case <-ctx.Done():
			errs = append(errs, ctx.Err())
		}
	})
	return errors.Join(errs...)
}

// Ready reports whether the gateway serves (decoys may still be loading: it fails open).
func (g *Gateway) Ready() bool {
	select {
	case <-g.stop:
		return false
	default:
		return !g.started.IsZero()
	}
}

// Overhead returns the p50 and p99 time the gateway added to forwarded requests over the last
// five minutes.
func (g *Gateway) Overhead() (p50, p99 time.Duration) {
	b := g.m.overWin.Snapshot(time.Now().Unix())
	ms := func(q float64) time.Duration {
		return time.Duration(metrics.Percentile(b, q) * float64(time.Millisecond))
	}
	return ms(0.5), ms(0.99)
}

// DecoysReady reports whether the virtual decoy routes are minted and served.
func (g *Gateway) DecoysReady() bool { return g.decoys.Load() != nil }

// AdminHandler serves /metrics, /healthz and /readyz.
func (g *Gateway) AdminHandler() http.Handler {
	mux := http.NewServeMux()
	mux.Handle("GET /metrics", g.m.reg.Handler())
	mux.HandleFunc("GET /healthz", func(w http.ResponseWriter, r *http.Request) { plainText(w, 200, "ok\n") })
	mux.HandleFunc("GET /readyz", g.readyz)
	return mux
}

func (g *Gateway) readyz(w http.ResponseWriter, r *http.Request) {
	if !g.Ready() {
		plainText(w, http.StatusServiceUnavailable, "not ready\n")
		return
	}
	plainText(w, 200, "ok\n")
}

func plainText(w http.ResponseWriter, code int, s string) {
	w.Header().Set("Content-Type", "text/plain; charset=utf-8")
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(code)
	_, _ = io.WriteString(w, s)
}

// decoyLoop mints (or finds) the virtual decoys, retrying until the trap server answers.
func (g *Gateway) decoyLoop() {
	if g.opts.Backend == nil || g.cfg.DisableDecoys {
		return
	}
	specs := append(append([]DecoySpec{}, g.specs...), misdirectSpec)
	wait := time.Second
	for {
		ds, err := ensureDecoys(g.opts.Backend, specs, g.cfg.TrapURL)
		if err == nil {
			g.installDecoys(ds)
			return
		}
		g.logf("gateway: can't set up decoy routes yet (requests pass through unchanged): %v", err)
		select {
		case <-g.stop:
			return
		case <-time.After(wait):
		}
		if wait < 30*time.Second {
			wait *= 2
		}
	}
}

func (g *Gateway) installDecoys(ds []*virtualDecoy) {
	var routes []*virtualDecoy
	c := &crumbs{}
	for _, d := range ds {
		if d.spec.Route == misdirectRoute {
			g.misdirect.Store(d)
			continue
		}
		routes = append(routes, d)
		if d.spec.Robots != "" {
			c.robots = append(c.robots, d.spec.Robots)
		}
		if c.html == "" && strings.HasSuffix(d.spec.Route, "/*") {
			c.html = "<!-- ops: internal API reference moved to " + strings.TrimSuffix(d.spec.Route, "*") + "docs (OPS-2291) -->"
		}
	}
	if c.html == "" && len(routes) > 0 {
		c.html = "<!-- ops: config backup at " + exampleURL(routes[0].spec.Route) + " -->"
	}
	g.breadcrumbs.Store(c)
	g.decoys.Store(newRouteSet(routes))
}

func exampleURL(route string) string {
	if strings.HasSuffix(route, "/*") {
		return strings.TrimSuffix(route, "*") + "docs"
	}
	return strings.ReplaceAll(route, "*", "db-2026-12-01")
}

func (g *Gateway) healthLoop() {
	t := time.NewTicker(10 * time.Second)
	defer t.Stop()
	for {
		for _, rt := range g.all {
			hostport := rt.target.Host
			if rt.target.Port() == "" {
				port := "80"
				if rt.target.Scheme == "https" {
					port = "443"
				}
				hostport = net.JoinHostPort(rt.target.Hostname(), port)
			}
			c, err := net.DialTimeout("tcp", hostport, 2*time.Second)
			if err == nil {
				c.Close()
				rt.healthy.Store(true)
				rt.lastErr.Store("")
			} else {
				rt.healthy.Store(false)
				rt.lastErr.Store(err.Error())
			}
			up := 0.0
			if err == nil {
				up = 1
			}
			g.m.upstreamUp.With(rt.target.String()).Set(up)
		}
		select {
		case <-g.stop:
			return
		case <-t.C:
		}
	}
}

// instance is the stats snapshot sent with every report.
func (g *Gateway) instance() trap.GatewayInstance {
	now := time.Now()
	in := trap.GatewayInstance{ID: g.id, Version: version.Version, Mode: g.opts.Mode, Listen: g.cfg.Listen, StartedAt: g.started.UTC(),
		RPS: g.m.rate.perSecond(now.Unix()), Sessions: g.sessions.len(), Requests: g.m.total.Load(), Actions: map[string]uint64{},
		EngineErrors: uint64(g.m.engineErrors.Get()), EventsDropped: uint64(g.m.eventsDropped.Get()),
		Overhead: g.m.overWin.Snapshot(now.Unix()), Upstream: g.m.upWin.Snapshot(now.Unix())}
	if g.ln != nil {
		in.Listen = g.ln.Addr().String()
	}
	for _, a := range allActions {
		in.Actions[a] = uint64(g.m.requests[a].Get())
	}
	for _, rt := range g.all {
		e, _ := rt.lastErr.Load().(string)
		in.Routes = append(in.Routes, trap.GatewayRoute{Host: rt.host, Upstream: rt.target.String(), Healthy: rt.healthy.Load(), LastError: e})
	}
	return in
}

// setVerdict applies an incident verdict that came back from the trap server to a session.
func (g *Gateway) setVerdict(key string, r trap.GatewayEventResult) {
	s := g.sessions.lookup(key)
	if s == nil {
		return
	}
	s.mu.Lock()
	s.label, s.confidence = r.Label, r.Confidence
	s.selfReported = s.selfReported || r.SelfReported
	s.mu.Unlock()
}

// ---- request path ----

type stateKey struct{}

// reqState follows one request through the proxy.
type reqState struct {
	start     time.Time
	route     *route
	peer, ip  string
	trusted   bool
	key       string
	sess      *session
	rreq      rules.Request
	evaluated bool
	skip      bool
	vd        *virtualDecoy // served if the upstream answers 404
	robots    bool
	html      bool
	stripEnc  bool
	counted   bool
	tarpit    time.Duration
	upStart   time.Time
	upEnd     time.Time

	after       bool // run afterResponse once the response is out
	afterStatus int
	afterDecoy  *virtualDecoy
}

// defer_ schedules the session update for after the response was sent.
func (st *reqState) defer_(upstreamStatus int, d *virtualDecoy) {
	st.after, st.afterStatus, st.afterDecoy = true, upstreamStatus, d
}

// finish runs the deferred session update. The response is flushed first, so session-phase rules
// never delay the answer the client is waiting for; on a keep-alive connection the client's next
// request is read only after this returns, so a flag set here applies to it.
func (g *Gateway) finish(w http.ResponseWriter, r *http.Request, st *reqState) {
	if !st.after {
		return
	}
	_ = http.NewResponseController(w).Flush()
	g.afterResponse(r, st, st.afterStatus, st.afterDecoy, time.Now())
}

func stateFrom(ctx context.Context) *reqState {
	st, _ := ctx.Value(stateKey{}).(*reqState)
	return st
}

var (
	errServeDecoy  = errors.New("flytrap: serve decoy")
	errServeRobots = errors.New("flytrap: serve robots")
)

// plan is what the decision step chose.
type plan struct {
	action  string
	vd      *virtualDecoy
	claimed bool
}

// ServeHTTP is the gateway's request path.
func (g *Gateway) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	now := time.Now()
	if g.cfg.HealthPath != "" && r.URL.Path == g.cfg.HealthPath {
		g.readyz(w, r)
		return
	}
	rt := g.route(r.Host)
	if rt == nil {
		plainText(w, http.StatusBadGateway, "Bad Gateway\n")
		return
	}
	if g.maxBody > 0 && r.ContentLength > g.maxBody {
		plainText(w, http.StatusRequestEntityTooLarge, "Request Entity Too Large\n")
		return
	}
	if g.maxBody > 0 && r.Body != nil && r.Body != http.NoBody {
		r.Body = http.MaxBytesReader(w, r.Body, g.maxBody)
	}
	st := &reqState{start: now, route: rt}
	st.peer = peerIP(r)
	st.trusted = g.isTrusted(st.peer)
	st.ip = st.peer
	if st.trusted {
		st.ip = g.clientFromXFF(r, st.peer)
	}
	p := g.decide(r, st, now)
	switch p.action {
	case rules.ActionBlock:
		g.count(st, actBlock, now)
		g.serveBlock(w)
		return
	case rules.ActionMisdirect:
		d := p.vd
		if d == nil {
			d = g.misdirect.Load()
		}
		if d != nil {
			g.count(st, actMisdirect, now)
			g.serveDecoy(w, r, st, d, "misdirect", now)
			g.finish(w, r, st)
			return
		}
		// No decoy minted yet: fail open.
	case rules.ActionTarpit:
		g.count(st, actTarpit, now)
		g.tarpit(r.Context(), st)
	case rules.ActionSkip:
		g.count(st, actSkip, now)
		st.skip = true
	}
	if p.claimed && p.vd != nil {
		g.count(st, actDecoy, now)
		g.serveDecoy(w, r, st, p.vd, "claimed", now)
		g.finish(w, r, st)
		return
	}
	st.vd = p.vd
	if (r.Method == http.MethodGet || r.Method == http.MethodHead) && g.breadcrumbs.Load() != nil {
		if r.URL.Path == "/robots.txt" && g.cfg.Breadcrumbs.Robots {
			st.robots, st.stripEnc = true, true
		} else if g.cfg.Breadcrumbs.HTML && strings.Contains(r.Header.Get("Accept"), "text/html") {
			st.html, st.stripEnc = true, true
		}
	}
	g.proxy.ServeHTTP(w, r.WithContext(context.WithValue(r.Context(), stateKey{}, st)))
	g.finish(w, r, st)
}

// decide updates the session and runs request-phase rules. Any panic in here (session tracking,
// the rules engine) is logged and the request is forwarded unchanged.
func (g *Gateway) decide(r *http.Request, st *reqState, now time.Time) (p plan) {
	defer func() {
		if e := recover(); e != nil {
			g.m.engineErrors.Inc()
			g.logf("gateway: request handling panicked, forwarding unchanged: %v", e)
			p = plan{}
		}
	}()
	ua := r.Header.Get("User-Agent")
	cookie := ""
	if c, err := r.Cookie(CookieName); err == nil {
		cookie = c.Value
	}
	key, has := sessionKey(cookie, st.ip, ua, r.Header.Get("Accept-Language"))
	s := g.sessions.get(key, has, st.ip, ua, now)
	st.key, st.sess = key, s
	selfReport := hasSelfReport(r.Header)
	s.mu.Lock()
	s.touch(r.URL.Path, now)
	if has {
		s.hasCookie = true
	}
	if selfReport {
		s.selfReported = true
	}
	flag := ""
	if now.Before(s.flagUntil) {
		flag = s.flag
	}
	s.mu.Unlock()

	getLike := r.Method == http.MethodGet || r.Method == http.MethodHead
	if getLike {
		if rs := g.decoys.Load(); rs != nil {
			p.vd = rs.match(r.URL.Path)
			if g.claimed(r.URL.Path) {
				p.claimed = true
				if p.vd == nil {
					p.vd = g.misdirect.Load()
				}
			}
		}
	}
	if g.opts.Engine != nil {
		st.rreq = ruleRequest(r, st.ip)
		st.evaluated = true
		d := rules.Decoy{}
		if p.claimed && p.vd != nil {
			d = rules.Decoy{Hit: true, Kind: p.vd.spec.Type}
		}
		s.mu.Lock()
		snap := s.snapshot(now)
		s.mu.Unlock()
		hits := g.evaluate(rules.PhaseRequest, st.rreq, snap, d)
		if len(hits) > 0 {
			g.recordHits(r, st, hits, snap, now)
		}
		if a, _ := rules.Decide(hits); a != "" && a != rules.ActionLog {
			p.action = a
		}
	}
	if p.action == "" && flag != "" {
		p.action = flag
	}
	return p
}

// evaluate runs the engine and fails open on a panic.
func (g *Gateway) evaluate(phase string, r rules.Request, s rules.Session, d rules.Decoy) (hits []rules.Hit) {
	defer func() {
		if e := recover(); e != nil {
			g.m.engineErrors.Inc()
			g.logf("gateway: rules engine panicked, request forwarded unchanged: %v", e)
			hits = nil
		}
	}()
	return g.opts.Engine.Evaluate(phase, r, s, d)
}

func (g *Gateway) count(st *reqState, action string, now time.Time) {
	if st.counted {
		return
	}
	st.counted = true
	g.m.count(action, now)
}

func (g *Gateway) claimed(p string) bool {
	for _, c := range g.cfg.ClaimPaths {
		if matchPattern(c, p) {
			return true
		}
	}
	return false
}

func (g *Gateway) route(host string) *route {
	if len(g.routes) > 0 {
		h := strings.ToLower(host)
		if i := strings.LastIndexByte(h, ':'); i >= 0 && !strings.HasSuffix(h, "]") {
			h = h[:i]
		}
		if rt, ok := g.routes[h]; ok {
			return rt
		}
	}
	return g.def
}

func peerIP(r *http.Request) string {
	h, _, err := net.SplitHostPort(r.RemoteAddr)
	if err != nil {
		return r.RemoteAddr
	}
	return h
}

func (g *Gateway) isTrusted(ip string) bool {
	if len(g.trusted) == 0 {
		return false
	}
	p := net.ParseIP(ip)
	if p == nil {
		return false
	}
	for _, n := range g.trusted {
		if n.Contains(p) {
			return true
		}
	}
	return false
}

// clientFromXFF walks X-Forwarded-For from the right, skipping trusted proxies.
func (g *Gateway) clientFromXFF(r *http.Request, peer string) string {
	var hops []string
	for _, v := range r.Header.Values("X-Forwarded-For") {
		for _, h := range strings.Split(v, ",") {
			if h = strings.TrimSpace(h); h != "" {
				hops = append(hops, h)
			}
		}
	}
	for i := len(hops) - 1; i >= 0; i-- {
		if net.ParseIP(hops[i]) == nil {
			break
		}
		if !g.isTrusted(hops[i]) {
			return hops[i]
		}
	}
	if len(hops) > 0 && net.ParseIP(hops[0]) != nil {
		return hops[0]
	}
	return peer
}

func hasSelfReport(h http.Header) bool {
	for _, kv := range attrib.Headers {
		if h.Get(kv[0]) != "" {
			return true
		}
	}
	return false
}

// ruleRequest is the request as rules see it.
func ruleRequest(r *http.Request, ip string) rules.Request {
	hs := make(map[string]string, len(r.Header))
	for k, v := range r.Header {
		if len(v) > 0 && len(hs) < 64 {
			hs[strings.ToLower(k)] = v[0]
		}
	}
	bs := r.ContentLength
	if bs < 0 {
		bs = 0
	}
	return rules.Request{Method: r.Method, Path: r.URL.Path, Query: r.URL.RawQuery, Host: r.Host, IP: ip, UA: r.Header.Get("User-Agent"),
		ContentType: r.Header.Get("Content-Type"), Proto: r.Proto, Headers: hs, BodySize: bs}
}

// keptHeaders are stored with gateway events: enough for the client fingerprint, nothing more.
var keptHeaders = []string{"User-Agent", "Accept", "Accept-Language", "Accept-Encoding", "Sec-Fetch-Mode", "Sec-Fetch-Site",
	"Sec-Ch-Ua", "Referer", "Content-Type", "Connection"}

func (g *Gateway) baseEvent(r *http.Request, st *reqState, now time.Time) model.Event {
	h := map[string]string{}
	for _, k := range keptHeaders {
		if v := r.Header.Get(k); v != "" {
			if len(v) > 300 {
				v = v[:300]
			}
			h[strings.ToLower(k)] = v
		}
	}
	p := r.URL.RequestURI()
	if len(p) > 500 {
		p = p[:500]
	}
	ev := model.Event{Protocol: "http", SourceIP: st.ip, UserAgent: r.Header.Get("User-Agent"), Method: r.Method, Path: p, Headers: h,
		Time: now.UTC(), Detail: map[string]any{"gateway": g.id}}
	if sr := attrib.FromHeaders(r.Header); len(sr) > 0 {
		ev.Detail["self_report"] = sr
	}
	return ev
}

// recordHits queues rule-hit events. The rules package's Recorder rate-limits log-mode hits per
// rule and session; enforced hits are always recorded (each one changed a response).
func (g *Gateway) recordHits(r *http.Request, st *reqState, hits []rules.Hit, snap rules.Session, now time.Time) {
	s := st.sess
	s.mu.Lock()
	s.ruleHits += len(hits)
	s.mu.Unlock()
	for _, h := range hits {
		g.m.ruleHits.With(h.RuleID, modeOf(h)).Inc()
	}
	if g.opts.Backend == nil {
		return
	}
	evs := g.recorder.Events(hits, st.rreq, snap)
	if len(evs) == 0 {
		return
	}
	base := g.baseEvent(r, st, now)
	s.mu.Lock()
	sd := s.detail(now)
	s.mu.Unlock()
	for _, ev := range evs {
		ev.Headers, ev.Path, ev.UserAgent = base.Headers, base.Path, base.UserAgent
		for k, v := range base.Detail {
			ev.Detail[k] = v
		}
		ev.Detail["session"] = sd
		g.rep.add(ev, st.key)
	}
}

func modeOf(h rules.Hit) string {
	if h.Simulated {
		return rules.ModeLog
	}
	return rules.ModeEnforce
}

// afterResponse updates the session with the outcome and runs session-phase rules; an enforcing
// session rule flags the session, so its action applies to the session's next requests.
func (g *Gateway) afterResponse(r *http.Request, st *reqState, upstreamStatus int, decoy *virtualDecoy, now time.Time) {
	defer func() {
		if e := recover(); e != nil {
			g.m.engineErrors.Inc()
			g.logf("gateway: session update panicked: %v", e)
		}
	}()
	s := st.sess
	if s == nil {
		return
	}
	s.mu.Lock()
	if upstreamStatus == http.StatusNotFound {
		s.nf.add(now.Unix())
	}
	if decoy != nil {
		s.decoyHits++
	}
	snap := s.snapshot(now)
	s.mu.Unlock()
	if g.opts.Engine == nil || st.skip {
		return
	}
	if !st.evaluated {
		st.rreq = ruleRequest(r, st.ip)
	}
	d := rules.Decoy{}
	if decoy != nil {
		d = rules.Decoy{Hit: true, Kind: decoy.spec.Type}
	}
	hits := g.evaluate(rules.PhaseSession, st.rreq, snap, d)
	if len(hits) == 0 {
		return
	}
	g.recordHits(r, st, hits, snap, now)
	if a, win := rules.Decide(hits); a != "" && a != rules.ActionLog && win != nil {
		ttl := g.cfg.FlagTTL.Duration
		if ttl <= 0 {
			ttl = 15 * time.Minute
		}
		s.mu.Lock()
		s.flag, s.flagRule, s.flagUntil = a, win.RuleID, now.Add(ttl)
		s.mu.Unlock()
	}
}

// ---- answers Flytrap gives itself ----

func acceptsHTML(r *http.Request) bool { return strings.Contains(r.Header.Get("Accept"), "text/html") }

// ensureCookie gives a cookie-less client the __ft session cookie on a response Flytrap serves, so
// the session survives IP and user-agent changes. App responses are never touched.
func (g *Gateway) ensureCookie(w http.ResponseWriter, r *http.Request, st *reqState) {
	if st.sess == nil {
		return
	}
	if c, err := r.Cookie(CookieName); err == nil && validCookie(c.Value) {
		return
	}
	v := newCookieValue()
	secure := r.TLS != nil || (st.trusted && strings.EqualFold(r.Header.Get("X-Forwarded-Proto"), "https"))
	http.SetCookie(w, &http.Cookie{Name: CookieName, Value: v, Path: "/", HttpOnly: true, SameSite: http.SameSiteLaxMode, Secure: secure,
		MaxAge: 30 * 24 * 3600})
	g.sessions.alias("c_"+v, st.sess)
}

func (g *Gateway) serveDecoy(w http.ResponseWriter, r *http.Request, st *reqState, d *virtualDecoy, because string, now time.Time) {
	g.ensureCookie(w, r, st)
	body, ct, status := d.payload(), d.spec.ContentType, d.spec.Status
	if d.spec.Route == misdirectRoute && acceptsHTML(r) {
		body, ct, status = d.misdirectHTML(), "text/html; charset=utf-8", http.StatusOK
	}
	if status == 0 {
		status = http.StatusOK
	}
	h := w.Header()
	h.Set("Content-Type", ct)
	h.Set("Content-Length", fmt.Sprint(len(body)))
	h.Set("Cache-Control", "no-store")
	h.Set("X-Content-Type-Options", "nosniff")
	if d.spec.Gzip {
		name := r.URL.Path[strings.LastIndexByte(r.URL.Path, '/')+1:]
		if name != "" && validFileName(name) {
			h.Set("Content-Disposition", `attachment; filename="`+name+`"`)
		}
	}
	w.WriteHeader(status)
	if r.Method != http.MethodHead {
		_, _ = w.Write(body)
	}
	g.m.decoyHits.With(d.spec.Route).Inc()
	upstream := 0
	if because == "upstream_404" {
		upstream = http.StatusNotFound
	}
	if st.sess != nil && g.opts.Backend != nil {
		ev := g.baseEvent(r, st, now)
		ev.Kind, ev.DecoyID, ev.DecoyType = KindVirtualDecoy, d.decoyID, d.spec.Type
		ev.Detail["route"], ev.Detail["served_because"] = d.spec.Route, because
		st.sess.mu.Lock()
		st.sess.decoyHits++ // counted here for the snapshot; afterResponse must not count it again
		ev.Detail["session"] = st.sess.detail(now)
		st.sess.decoyHits--
		st.sess.mu.Unlock()
		g.rep.add(ev, st.key)
	}
	st.defer_(upstream, d)
}

func validFileName(s string) bool {
	if len(s) > 100 {
		return false
	}
	for _, r := range s {
		if !(r >= 'a' && r <= 'z' || r >= 'A' && r <= 'Z' || r >= '0' && r <= '9' || r == '-' || r == '_' || r == '.') {
			return false
		}
	}
	return true
}

func (g *Gateway) serveBlock(w http.ResponseWriter) {
	h := w.Header()
	h.Set("Content-Type", "text/html; charset=utf-8")
	h.Set("Cache-Control", "no-store")
	w.WriteHeader(http.StatusForbidden)
	_, _ = io.WriteString(w, "<!doctype html>\n<html><head><title>403 Forbidden</title></head><body><h1>Forbidden</h1>"+
		"<p>You don't have permission to access this resource.</p></body></html>\n")
}

// tarpit delays the request inside a concurrency cap. With no free slot it does not delay (fail open).
func (g *Gateway) tarpit(ctx context.Context, st *reqState) {
	release, ok := g.slot()
	if !ok {
		return
	}
	defer release()
	d := jitter(g.opts.TarpitMin, g.opts.TarpitMax)
	if d <= 0 {
		d = 2 * time.Second
	}
	if d > 10*time.Second {
		d = 10 * time.Second
	}
	t := time.NewTimer(d)
	defer t.Stop()
	start := time.Now()
	select {
	case <-t.C:
	case <-ctx.Done():
	case <-g.stop:
	}
	st.tarpit = time.Since(start)
}

func (g *Gateway) slot() (func(), bool) {
	if g.opts.TarpitSlot != nil {
		return g.opts.TarpitSlot()
	}
	select {
	case g.sem <- struct{}{}:
		return func() { <-g.sem }, true
	default:
		return nil, false
	}
}

func jitter(min, max time.Duration) time.Duration {
	if max <= min {
		return min
	}
	n, err := rand.Int(rand.Reader, big.NewInt(int64(max-min)))
	if err != nil {
		return min
	}
	return min + time.Duration(n.Int64())
}
