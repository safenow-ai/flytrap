package gateway

import (
	"errors"
	"fmt"
	"sync"
	"time"

	"github.com/safenow-ai/flytrap/internal/client"
	"github.com/safenow-ai/flytrap/internal/decoys"
	"github.com/safenow-ai/flytrap/internal/model"
	"github.com/safenow-ai/flytrap/internal/trap"
)

// Backend is the trap server the gateway reports to. ClientBackend talks to its admin API; tests
// use a fake.
type Backend interface {
	// Report records events (decoy touches, rule hits) and the gateway's stats.
	Report(rep trap.GatewayReport) (trap.GatewayReportResult, error)
	// Manifest lists decoys (the gateway looks for its own, Mode "gateway").
	Manifest() ([]*model.Decoy, error)
	// Materials reserves decoy values; Activate registers the rendered decoys.
	Materials(req decoys.Request) ([]decoys.Materials, error)
	Activate(ds []*model.Decoy) error
}

// ClientBackend adapts the admin API client.
type ClientBackend struct{ C *client.Client }

// Report implements Backend.
func (b ClientBackend) Report(rep trap.GatewayReport) (trap.GatewayReportResult, error) {
	return b.C.GatewayReport(rep)
}

// Manifest implements Backend.
func (b ClientBackend) Manifest() ([]*model.Decoy, error) { return b.C.Manifest() }

// Materials implements Backend.
func (b ClientBackend) Materials(req decoys.Request) ([]decoys.Materials, error) {
	return b.C.Materials(req)
}

// Activate implements Backend.
func (b ClientBackend) Activate(ds []*model.Decoy) error { return b.C.Activate(ds) }

// ensureDecoys finds this install's gateway decoys in the manifest and mints the missing ones.
func ensureDecoys(b Backend, specs []DecoySpec, baseURL string) ([]*virtualDecoy, error) {
	ds, err := b.Manifest()
	if err != nil {
		return nil, err
	}
	byRoute := map[string]*model.Decoy{}
	for _, d := range ds { // newest first: the last one written is the oldest, which every replica agrees on
		if d.Mode == "gateway" && d.Status == model.StatusActive && d.Meta["route"] != "" && d.Inserted != "" &&
			(baseURL == "" || d.Meta["base_url"] == baseURL) {
			byRoute[d.Meta["route"]] = d
		}
	}
	out := make([]*virtualDecoy, 0, len(specs))
	var missing []DecoySpec
	for _, sp := range specs {
		if d := byRoute[sp.Route]; d != nil {
			out = append(out, &virtualDecoy{spec: sp, decoyID: d.ID, content: d.Inserted})
		} else {
			missing = append(missing, sp)
		}
	}
	if len(missing) == 0 {
		return out, nil
	}
	req := decoys.Request{BaseURL: baseURL}
	for _, sp := range missing {
		req.Items = append(req.Items, decoys.Item{Type: sp.Type, PackID: "gateway"})
	}
	ms, err := b.Materials(req)
	if err != nil {
		return nil, err
	}
	if len(ms) != len(missing) {
		return nil, errors.New("trap server returned the wrong number of decoys")
	}
	var activate []*model.Decoy
	for i, sp := range missing {
		m := ms[i]
		content := sp.Render(m)
		toks := decoys.UsedTokens(m.Tokens, content)
		if len(toks) == 0 {
			return nil, fmt.Errorf("decoy route %s: rendered content holds no token", sp.Route)
		}
		d := &model.Decoy{ID: m.DecoyID, Type: sp.Type, PackID: "gateway", Location: "gateway:" + sp.Route, Host: "gateway", Mode: "gateway",
			Inserted: content, Tokens: toks, Status: model.StatusActive,
			Meta: map[string]string{"route": sp.Route, "description": "Gateway decoy route " + sp.Route}}
		if baseURL != "" {
			d.Meta["base_url"] = baseURL
		}
		activate = append(activate, d)
		out = append(out, &virtualDecoy{spec: sp, decoyID: d.ID, content: content})
	}
	if err := b.Activate(activate); err != nil {
		return nil, err
	}
	return out, nil
}

// reporter batches events to the trap server off the request path.
type reporter struct {
	g       *Gateway
	mu      sync.Mutex
	pending []pendingEvent
	wake    chan struct{}
}

type pendingEvent struct {
	ev  model.Event
	key string // session key, for the verdict that comes back
}

const (
	maxPending  = 10000
	reportBatch = 500
)

// How often queued events and stats go to the trap server (variables for tests).
var (
	reportPeriod = time.Second
	statsPeriod  = 10 * time.Second
)

func newReporter(g *Gateway) *reporter {
	return &reporter{g: g, wake: make(chan struct{}, 1)}
}

// add queues an event; it never blocks. Events beyond the queue size are dropped and counted.
func (r *reporter) add(ev model.Event, key string) {
	r.mu.Lock()
	if len(r.pending) >= maxPending {
		r.mu.Unlock()
		r.g.m.eventsDropped.Inc()
		return
	}
	r.pending = append(r.pending, pendingEvent{ev, key})
	n := len(r.pending)
	r.mu.Unlock()
	if n >= reportBatch {
		select {
		case r.wake <- struct{}{}:
		default:
		}
	}
}

func (r *reporter) run(stop <-chan struct{}) {
	t := time.NewTicker(reportPeriod)
	defer t.Stop()
	lastStats := time.Time{}
	for {
		select {
		case <-stop:
			r.flush(true)
			return
		case <-t.C:
		case <-r.wake:
		}
		r.mu.Lock()
		n := len(r.pending)
		r.mu.Unlock()
		if n > 0 || time.Since(lastStats) >= statsPeriod {
			if r.flush(false) {
				lastStats = time.Now()
			}
		}
	}
}

// flush sends up to one batch (or everything when final). Returns whether a report went out.
func (r *reporter) flush(final bool) bool {
	b := r.g.opts.Backend
	if b == nil {
		return false
	}
	sent := false
	for {
		r.mu.Lock()
		n := min(len(r.pending), reportBatch)
		batch := append([]pendingEvent(nil), r.pending[:n]...)
		r.mu.Unlock()
		rep := trap.GatewayReport{Instance: r.g.instance()}
		for _, p := range batch {
			rep.Events = append(rep.Events, p.ev)
		}
		res, err := b.Report(rep)
		if err != nil {
			r.g.logf("gateway: report to the trap server failed (will retry): %v", err)
			return sent
		}
		sent = true
		r.mu.Lock()
		r.pending = r.pending[n:]
		left := len(r.pending)
		r.mu.Unlock()
		for i, p := range batch {
			if i < len(res.Results) && res.Results[i].IncidentID != "" {
				r.g.setVerdict(p.key, res.Results[i])
			}
		}
		if left == 0 || (!final && left < reportBatch) {
			return sent
		}
	}
}
