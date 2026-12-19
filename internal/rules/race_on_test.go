//go:build race

package rules_test

// The race detector slows evaluation several times over; the latency budget is checked without it.
const raceEnabled = true
