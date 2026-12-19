// Package metrics is a small Prometheus text-format registry (counters, gauges, histograms) and a
// windowed latency histogram for percentiles. Hand-rolled so the binary stays free of the
// client_golang dependency tree; it implements the subset of the exposition format Flytrap needs.
package metrics

import (
	"fmt"
	"io"
	"math"
	"net/http"
	"sort"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
)

// Registry holds metric families and writes them in the Prometheus text format (version 0.0.4).
type Registry struct {
	mu       sync.Mutex
	families []family
	extra    []func(io.Writer)
}

type family interface {
	write(w io.Writer)
}

// NewRegistry returns an empty registry.
func NewRegistry() *Registry { return &Registry{} }

func (r *Registry) add(f family) {
	r.mu.Lock()
	r.families = append(r.families, f)
	r.mu.Unlock()
}

// Also appends the output of another writer (for example a second registry) to every scrape.
func (r *Registry) Also(f func(io.Writer)) {
	r.mu.Lock()
	r.extra = append(r.extra, f)
	r.mu.Unlock()
}

// Write writes every family.
func (r *Registry) Write(w io.Writer) {
	r.mu.Lock()
	fams := append([]family(nil), r.families...)
	extra := append([]func(io.Writer){}, r.extra...)
	r.mu.Unlock()
	for _, f := range fams {
		f.write(w)
	}
	for _, f := range extra {
		f(w)
	}
}

// Handler serves the registry.
func (r *Registry) Handler() http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "text/plain; version=0.0.4; charset=utf-8")
		w.Header().Set("Cache-Control", "no-store")
		r.Write(w)
	})
}

func header(w io.Writer, name, help, typ string) {
	fmt.Fprintf(w, "# HELP %s %s\n# TYPE %s %s\n", name, strings.ReplaceAll(help, "\n", " "), name, typ)
}

func escape(v string) string {
	v = strings.ReplaceAll(v, `\`, `\\`)
	v = strings.ReplaceAll(v, "\n", `\n`)
	return strings.ReplaceAll(v, `"`, `\"`)
}

func labelString(names, values []string, extra ...string) string {
	if len(names) == 0 && len(extra) == 0 {
		return ""
	}
	var b strings.Builder
	b.WriteByte('{')
	n := 0
	for i, k := range names {
		if n > 0 {
			b.WriteByte(',')
		}
		b.WriteString(k + `="` + escape(values[i]) + `"`)
		n++
	}
	for i := 0; i+1 < len(extra); i += 2 {
		if n > 0 {
			b.WriteByte(',')
		}
		b.WriteString(extra[i] + `="` + escape(extra[i+1]) + `"`)
		n++
	}
	b.WriteByte('}')
	return b.String()
}

func formatFloat(f float64) string {
	switch {
	case math.IsInf(f, 1):
		return "+Inf"
	case math.IsInf(f, -1):
		return "-Inf"
	case math.IsNaN(f):
		return "NaN"
	}
	return strconv.FormatFloat(f, 'g', -1, 64)
}

// Value is an atomic float64 (counter or gauge value).
type Value struct{ bits atomic.Uint64 }

// Add adds d.
func (v *Value) Add(d float64) {
	for {
		old := v.bits.Load()
		if v.bits.CompareAndSwap(old, math.Float64bits(math.Float64frombits(old)+d)) {
			return
		}
	}
}

// Inc adds 1.
func (v *Value) Inc() { v.Add(1) }

// Set sets the value (gauges).
func (v *Value) Set(f float64) { v.bits.Store(math.Float64bits(f)) }

// Get returns the value.
func (v *Value) Get() float64 { return math.Float64frombits(v.bits.Load()) }

// Vec is a counter or gauge family with labels.
type Vec struct {
	name, help, typ string
	labels          []string
	mu              sync.RWMutex
	children        map[string]*child
}

type child struct {
	values []string
	v      Value
}

// Counter registers a counter family.
func (r *Registry) Counter(name, help string, labels ...string) *Vec {
	v := &Vec{name: name, help: help, typ: "counter", labels: labels, children: map[string]*child{}}
	r.add(v)
	return v
}

// Gauge registers a gauge family.
func (r *Registry) Gauge(name, help string, labels ...string) *Vec {
	v := &Vec{name: name, help: help, typ: "gauge", labels: labels, children: map[string]*child{}}
	r.add(v)
	return v
}

// With returns the value for one label combination (created on first use). Callers on a hot path
// should keep the returned pointer.
func (v *Vec) With(values ...string) *Value {
	if len(values) != len(v.labels) {
		panic(fmt.Sprintf("metrics: %s wants %d labels, got %d", v.name, len(v.labels), len(values)))
	}
	key := strings.Join(values, "\xff")
	v.mu.RLock()
	c := v.children[key]
	v.mu.RUnlock()
	if c != nil {
		return &c.v
	}
	v.mu.Lock()
	defer v.mu.Unlock()
	if c = v.children[key]; c == nil {
		c = &child{values: append([]string(nil), values...)}
		v.children[key] = c
	}
	return &c.v
}

// Reset drops every child (gauges rebuilt on each scrape).
func (v *Vec) Reset() {
	v.mu.Lock()
	v.children = map[string]*child{}
	v.mu.Unlock()
}

func (v *Vec) write(w io.Writer) {
	v.mu.RLock()
	keys := make([]string, 0, len(v.children))
	for k := range v.children {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	header(w, v.name, v.help, v.typ)
	for _, k := range keys {
		c := v.children[k]
		fmt.Fprintf(w, "%s%s %s\n", v.name, labelString(v.labels, c.values), formatFloat(c.v.Get()))
	}
	v.mu.RUnlock()
}

// GaugeFunc registers a gauge read at scrape time.
func (r *Registry) GaugeFunc(name, help string, f func() float64) {
	r.add(funcFamily{name: name, help: help, typ: "gauge", f: f})
}

// CounterFunc registers a counter read at scrape time.
func (r *Registry) CounterFunc(name, help string, f func() float64) {
	r.add(funcFamily{name: name, help: help, typ: "counter", f: f})
}

type funcFamily struct {
	name, help, typ string
	f               func() float64
}

func (g funcFamily) write(w io.Writer) {
	header(w, g.name, g.help, g.typ)
	fmt.Fprintf(w, "%s %s\n", g.name, formatFloat(g.f()))
}

// HistogramVec is a histogram family.
type HistogramVec struct {
	name, help string
	labels     []string
	buckets    []float64
	mu         sync.RWMutex
	children   map[string]*Histogram
}

// Histogram is one histogram series.
type Histogram struct {
	values  []string
	buckets []float64
	counts  []atomic.Uint64 // per bucket (not cumulative); last is +Inf
	sum     Value
	count   atomic.Uint64
}

// DefBuckets are latency buckets in seconds, from 50µs to 30s.
var DefBuckets = []float64{0.00005, 0.0001, 0.00025, 0.0005, 0.001, 0.0025, 0.005, 0.01, 0.025, 0.05, 0.1, 0.25, 0.5, 1, 2.5, 5, 10, 30}

// Histogram registers a histogram family. buckets nil = DefBuckets.
func (r *Registry) Histogram(name, help string, buckets []float64, labels ...string) *HistogramVec {
	if buckets == nil {
		buckets = DefBuckets
	}
	h := &HistogramVec{name: name, help: help, labels: labels, buckets: buckets, children: map[string]*Histogram{}}
	r.add(h)
	return h
}

// With returns one series.
func (h *HistogramVec) With(values ...string) *Histogram {
	key := strings.Join(values, "\xff")
	h.mu.RLock()
	c := h.children[key]
	h.mu.RUnlock()
	if c != nil {
		return c
	}
	h.mu.Lock()
	defer h.mu.Unlock()
	if c = h.children[key]; c == nil {
		c = &Histogram{values: append([]string(nil), values...), buckets: h.buckets, counts: make([]atomic.Uint64, len(h.buckets)+1)}
		h.children[key] = c
	}
	return c
}

// Observe records one value.
func (h *Histogram) Observe(v float64) {
	i := sort.SearchFloat64s(h.buckets, v) // first bucket >= v
	h.counts[i].Add(1)
	h.sum.Add(v)
	h.count.Add(1)
}

func (h *HistogramVec) write(w io.Writer) {
	h.mu.RLock()
	keys := make([]string, 0, len(h.children))
	for k := range h.children {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	header(w, h.name, h.help, "histogram")
	for _, k := range keys {
		c := h.children[k]
		var cum uint64
		for i, b := range c.buckets {
			cum += c.counts[i].Load()
			fmt.Fprintf(w, "%s_bucket%s %d\n", h.name, labelString(h.labels, c.values, "le", formatFloat(b)), cum)
		}
		cum += c.counts[len(c.buckets)].Load()
		fmt.Fprintf(w, "%s_bucket%s %d\n", h.name, labelString(h.labels, c.values, "le", "+Inf"), cum)
		fmt.Fprintf(w, "%s_sum%s %s\n", h.name, labelString(h.labels, c.values), formatFloat(c.sum.Get()))
		fmt.Fprintf(w, "%s_count%s %d\n", h.name, labelString(h.labels, c.values), c.count.Load())
	}
	h.mu.RUnlock()
}
