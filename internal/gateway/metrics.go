package gateway

import (
	"fmt"
	"io"
	"sync/atomic"
	"time"

	"github.com/safenow-ai/flytrap/internal/metrics"
	"github.com/safenow-ai/flytrap/internal/version"
)

// Actions counted per request.
const (
	actPass      = "pass"
	actDecoy     = "decoy"
	actMisdirect = "misdirect"
	actTarpit    = "tarpit"
	actBlock     = "block"
	actSkip      = "skip"
)

var allActions = []string{actPass, actDecoy, actMisdirect, actTarpit, actBlock, actSkip}

type gwMetrics struct {
	reg           *metrics.Registry
	requests      map[string]*metrics.Value
	upstream      *metrics.Histogram
	overhead      *metrics.Histogram
	ruleHits      *metrics.Vec
	decoyHits     *metrics.Vec
	engineErrors  *metrics.Value
	eventsDropped *metrics.Value
	upstreamUp    *metrics.Vec

	upWin, overWin metrics.Window
	rate           rateCounter
	total          atomic.Uint64
}

func newMetrics(g *Gateway) *gwMetrics {
	r := metrics.NewRegistry()
	m := &gwMetrics{reg: r, requests: map[string]*metrics.Value{}}
	r.Also(func(w io.Writer) {
		fmt.Fprintf(w, "# HELP flytrap_gateway_info Gateway instance.\n# TYPE flytrap_gateway_info gauge\nflytrap_gateway_info{id=%q,version=%q} 1\n",
			g.id, version.Version)
	})
	req := r.Counter("flytrap_gateway_requests_total", "Requests through the gateway, by what the gateway did (pass = forwarded unchanged).", "action")
	for _, a := range allActions {
		m.requests[a] = req.With(a)
	}
	m.upstream = r.Histogram("flytrap_gateway_upstream_seconds", "Time from forwarding a request to the upstream's response headers.", nil).With()
	m.overhead = r.Histogram("flytrap_gateway_overhead_seconds", "Time the gateway itself added to a forwarded request (rules, sessions, proxying).",
		[]float64{0.00001, 0.000025, 0.00005, 0.0001, 0.00025, 0.0005, 0.001, 0.0025, 0.005, 0.01, 0.05}).With()
	m.ruleHits = r.Counter("flytrap_gateway_rule_hits_total", "Rule hits, by rule and whether the rule enforced or only logged.", "rule", "mode")
	m.decoyHits = r.Counter("flytrap_gateway_decoy_hits_total", "Virtual decoy routes served, by route.", "route")
	m.engineErrors = r.Counter("flytrap_gateway_engine_errors_total", "Rules engine panics and errors (the request was forwarded unchanged).").With()
	m.eventsDropped = r.Counter("flytrap_gateway_events_dropped_total", "Events not sent to the trap server because the queue was full.").With()
	m.upstreamUp = r.Gauge("flytrap_gateway_upstream_up", "1 when the upstream accepts TCP connections.", "upstream")
	r.GaugeFunc("flytrap_gateway_sessions", "Sessions tracked in memory.", func() float64 { return float64(g.sessions.len()) })
	return m
}

func (m *gwMetrics) count(action string, now time.Time) {
	m.requests[action].Inc()
	m.total.Add(1)
	m.rate.add(now.Unix())
}

func (m *gwMetrics) observe(upstream, overhead time.Duration, now time.Time) {
	sec := now.Unix()
	m.upstream.Observe(upstream.Seconds())
	m.overhead.Observe(overhead.Seconds())
	m.upWin.Observe(float64(upstream)/float64(time.Millisecond), sec)
	m.overWin.Observe(float64(overhead)/float64(time.Millisecond), sec)
}

// rateCounter counts requests per second over the last minute, lock-free.
type rateCounter struct {
	sec [60]atomic.Int64
	n   [60]atomic.Int64
}

func (r *rateCounter) add(now int64) {
	i := now % 60
	if s := r.sec[i].Load(); s != now && r.sec[i].CompareAndSwap(s, now) {
		r.n[i].Store(0)
	}
	r.n[i].Add(1)
}

// perSecond is the average over the last 60 complete seconds.
func (r *rateCounter) perSecond(now int64) float64 {
	var t int64
	for i := range r.sec {
		if s := r.sec[i].Load(); s < now && now-s <= 60 {
			t += r.n[i].Load()
		}
	}
	return float64(t) / 60
}
