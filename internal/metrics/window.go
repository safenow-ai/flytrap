package metrics

import (
	"math"
	"sync/atomic"
)

// Window is a latency histogram over the last WindowMinutes minutes, for p50/p99 in the console.
// Buckets are geometric (factor 1.25 from 5µs), so a percentile is within about 12% of the truth.
// Observe is lock-free; a slot is cleared by the first observation of a new minute (a few concurrent
// observations at the minute boundary may be lost, which is fine for a dashboard number).
type Window struct {
	slots [WindowMinutes]windowSlot
}

// WindowMinutes is how far back a Window looks.
const WindowMinutes = 5

// NumBuckets is the number of buckets in a Window snapshot.
const NumBuckets = 80

const (
	firstBound = 0.005 // ms
	factor     = 1.25
)

var logFactor = math.Log(factor)

type windowSlot struct {
	minute atomic.Int64
	counts [NumBuckets]atomic.Uint64
}

// BucketBound is the upper bound (ms) of bucket i; the last bucket is +Inf.
func BucketBound(i int) float64 {
	if i >= NumBuckets-1 {
		return math.Inf(1)
	}
	return firstBound * math.Pow(factor, float64(i))
}

func bucketOf(ms float64) int {
	if ms <= firstBound {
		return 0
	}
	i := int(math.Ceil(math.Log(ms/firstBound) / logFactor))
	if i >= NumBuckets {
		return NumBuckets - 1
	}
	return i
}

// Observe records ms at unix time nowSec.
func (w *Window) Observe(ms float64, nowSec int64) {
	minute := nowSec / 60
	s := &w.slots[minute%WindowMinutes]
	if m := s.minute.Load(); m != minute && s.minute.CompareAndSwap(m, minute) {
		for i := range s.counts {
			s.counts[i].Store(0)
		}
	}
	s.counts[bucketOf(ms)].Add(1)
}

// Snapshot returns the merged bucket counts of the last WindowMinutes minutes.
func (w *Window) Snapshot(nowSec int64) []uint64 {
	out := make([]uint64, NumBuckets)
	minute := nowSec / 60
	for i := range w.slots {
		s := &w.slots[i]
		if m := s.minute.Load(); m <= minute && minute-m < WindowMinutes {
			for j := range s.counts {
				out[j] += s.counts[j].Load()
			}
		}
	}
	return out
}

// Merge adds b into a (both NumBuckets long; shorter inputs are ignored past their end).
func Merge(a, b []uint64) {
	for i := 0; i < len(a) && i < len(b); i++ {
		a[i] += b[i]
	}
}

// Percentile returns the q-quantile (0..1) in ms from bucket counts, interpolating inside the
// bucket. 0 when there are no observations.
func Percentile(counts []uint64, q float64) float64 {
	var total uint64
	for _, c := range counts {
		total += c
	}
	if total == 0 {
		return 0
	}
	rank := q * float64(total)
	var cum float64
	for i, c := range counts {
		if c == 0 {
			continue
		}
		if cum+float64(c) >= rank {
			lo := 0.0
			if i > 0 {
				lo = BucketBound(i - 1)
			}
			hi := BucketBound(i)
			if math.IsInf(hi, 1) {
				return lo
			}
			frac := (rank - cum) / float64(c)
			return lo + (hi-lo)*frac
		}
		cum += float64(c)
	}
	return BucketBound(NumBuckets - 2)
}

// Count is the number of observations in a snapshot.
func Count(counts []uint64) uint64 {
	var n uint64
	for _, c := range counts {
		n += c
	}
	return n
}
