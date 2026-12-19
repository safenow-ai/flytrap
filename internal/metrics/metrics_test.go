package metrics

import (
	"math"
	"strings"
	"testing"
)

func TestExposition(t *testing.T) {
	r := NewRegistry()
	c := r.Counter("x_total", "Things.", "kind")
	c.With(`a"b`).Add(2)
	c.With("c").Inc()
	r.Gauge("g", "A gauge.").With().Set(1.5)
	h := r.Histogram("h_seconds", "Latency.", []float64{0.1, 1})
	h.With().Observe(0.05)
	h.With().Observe(0.5)
	h.With().Observe(5)
	r.GaugeFunc("f", "Func.", func() float64 { return 7 })
	var b strings.Builder
	r.Write(&b)
	out := b.String()
	for _, want := range []string{
		"# TYPE x_total counter", `x_total{kind="a\"b"} 2`, `x_total{kind="c"} 1`, "g 1.5",
		`h_seconds_bucket{le="0.1"} 1`, `h_seconds_bucket{le="1"} 2`, `h_seconds_bucket{le="+Inf"} 3`, "h_seconds_sum 5.55", "h_seconds_count 3",
		"# TYPE f gauge", "f 7",
	} {
		if !strings.Contains(out, want) {
			t.Errorf("missing %q in\n%s", want, out)
		}
	}
}

func TestWindowPercentiles(t *testing.T) {
	var w Window
	now := int64(1_000_000)
	for i := 1; i <= 100; i++ {
		w.Observe(float64(i)/10, now) // 0.1 .. 10 ms
	}
	b := w.Snapshot(now)
	if Count(b) != 100 {
		t.Fatalf("count %d", Count(b))
	}
	for q, want := range map[float64]float64{0.5: 5, 0.99: 9.9} {
		if got := Percentile(b, q); math.Abs(got-want)/want > 0.15 {
			t.Errorf("p%.0f = %.3f, want about %.1f", q*100, got, want)
		}
	}
	// Observations older than the window drop out.
	if n := Count(w.Snapshot(now + 6*60)); n != 0 {
		t.Errorf("stale observations counted: %d", n)
	}
	if Percentile(make([]uint64, NumBuckets), 0.99) != 0 {
		t.Error("empty percentile")
	}
}
