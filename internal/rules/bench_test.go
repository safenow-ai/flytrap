package rules_test

import (
	"fmt"
	"os"
	"runtime"
	"sort"
	"strings"
	"testing"
	"time"

	"github.com/safenow-ai/flytrap/internal/feed"
	"github.com/safenow-ai/flytrap/internal/rules"
	rulesbundle "github.com/safenow-ai/flytrap/rules"
)

// benchSet builds an engine with n rules: the managed ruleset from the embedded bundle, then copies
// of it under custom IDs (each made distinct so nothing is shared) until there are n. All are in
// enforce mode so every hit goes through the full path.
func benchSet(tb testing.TB, n int) *rules.Set {
	tb.Helper()
	b, err := feed.ParseBundle(rulesbundle.Bundle)
	if err != nil {
		tb.Fatal(err)
	}
	var base []*rules.Rule
	paths := make([]string, 0, len(b.RuleFiles()))
	for p := range b.RuleFiles() {
		paths = append(paths, p)
	}
	sort.Strings(paths)
	for _, p := range paths {
		rs, err := rules.ParseRules(b.Files[p], p, rules.SourceManaged)
		if err != nil {
			tb.Fatal(err)
		}
		base = append(base, rs...)
	}
	dir := tb.TempDir()
	var sb strings.Builder
	for i := 0; i < n; i++ {
		r := base[i%len(base)]
		fmt.Fprintf(&sb, "---\nid: C-bench-%03d\nversion: 1\nname: bench %d\nseverity: %s\nphase: %s\naction: misdirect\nmode: enforce\nevidence: [ai_agent]\nscore: 1\nexpression: %q\n",
			i, i, r.Severity, r.Phase, "("+strings.TrimSpace(r.Expression)+fmt.Sprintf(") && request.host != \"bench-%d.invalid\"", i))
	}
	if err := os.WriteFile(dir+"/bench.yaml", []byte(sb.String()), 0o600); err != nil {
		tb.Fatal(err)
	}
	s, err := rules.New(rules.Options{CustomDir: dir})
	if err != nil {
		tb.Fatal(err)
	}
	if got := len(s.Rules()); got != n {
		tb.Fatalf("loaded %d rules, want %d", got, n)
	}
	return s
}

type benchCase struct {
	r rules.Request
	s rules.Session
	d rules.Decoy
}

func benchTraffic() []benchCase {
	chrome := "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36"
	browserHeaders := map[string]string{"accept": "text/html,application/xhtml+xml", "accept-language": "en-US,en;q=0.9",
		"accept-encoding": "gzip, deflate, br", "sec-ch-ua": `"Google Chrome";v="131", "Chromium";v="131"`, "sec-fetch-mode": "navigate",
		"sec-fetch-site": "none", "cookie": "session=abc", "user-agent": chrome, "host": "shop.example", "connection": "keep-alive"}
	return []benchCase{
		{rules.Request{Method: "GET", Path: "/products/42", Query: "ref=home", Host: "shop.example", IP: "198.51.100.1", UA: chrome, Headers: browserHeaders, Proto: "HTTP/2.0"},
			rules.Session{ID: "a", Requests: 12, Requests1m: 4, DistinctPaths: 9, MedianGapMs: 6000, AgeS: 300, HasCookie: true, Label: "human", Confidence: 0.7}, rules.Decoy{}},
		{rules.Request{Method: "GET", Path: "/.env", Host: "shop.example", IP: "203.0.113.5", UA: "python-httpx/0.27.0", Headers: map[string]string{"accept": "*/*", "accept-encoding": "gzip"}, Proto: "HTTP/1.1"},
			rules.Session{ID: "b", Requests: 6, Requests1m: 6, DistinctPaths: 6, NotFound1m: 4, SecretPathHits1m: 3, MedianGapMs: 3200, AgeS: 20}, rules.Decoy{Hit: true, Kind: "beacon"}},
		{rules.Request{Method: "GET", Path: "/wp-login.php", Query: "id=1+UNION+SELECT+NULL--", Host: "shop.example", IP: "192.0.2.9",
			UA: "Mozilla/5.0 (compatible; Nuclei - Open-source project (github.com/projectdiscovery/nuclei))", Headers: map[string]string{"accept": "*/*", "x-forwarded-for": "${jndi:ldap://x/a}"}},
			rules.Session{ID: "c", Requests: 900, Requests1m: 300, DistinctPaths: 850, NotFound1m: 280, MedianGapMs: 40, AgeS: 50}, rules.Decoy{}},
		{rules.Request{Method: "POST", Path: "/mcp", Host: "shop.example", IP: "203.0.113.77", UA: "@modelcontextprotocol/sdk/1.17.0", ContentType: "application/json", BodySize: 300,
			Headers: map[string]string{"mcp-protocol-version": "2025-06-18", "accept": "application/json, text/event-stream", "x-client-model": "gpt-5"}},
			rules.Session{ID: "d", Requests: 5, DistinctPaths: 4, MedianGapMs: 2500, SelfReported: true, DecoyHits: 2}, rules.Decoy{Hit: true, Kind: "mcp"}},
		{rules.Request{Method: "GET", Path: "/api/v1/orders", Query: "page=2", Host: "shop.example", IP: "198.51.100.2", UA: "okhttp/4.12.0",
			Headers: map[string]string{"authorization": "Bearer x", "accept": "application/json"}},
			rules.Session{ID: "e", Requests: 40, Requests1m: 20, DistinctPaths: 3, MedianGapMs: 900, HasCookie: true}, rules.Decoy{}},
	}
}

// evalRequest is the work the gateway does per request: the request phase, then the session phase.
func evalRequest(s *rules.Set, c benchCase) int {
	n := len(s.Evaluate(rules.PhaseRequest, c.r, c.s, c.d))
	return n + len(s.Evaluate(rules.PhaseSession, c.r, c.s, c.d))
}

// TestEvaluationBudget enforces the design budget: 200 rules evaluate in under 1 ms at p99. Each
// request runs both phases. On Linux the check uses the thread's CPU time, so other processes on
// the machine do not decide it (wall-clock figures are logged next to it); a run that still misses
// is retried twice, since a shared machine also slows the CPU itself (hyperthreads, caches).
func TestEvaluationBudget(t *testing.T) {
	if testing.Short() {
		t.Skip("latency check")
	}
	runtime.LockOSThread()
	defer runtime.UnlockOSThread()
	s := benchSet(t, 200)
	traffic := benchTraffic()
	for i := 0; i < 500; i++ { // warm up
		evalRequest(s, traffic[i%len(traffic)])
	}
	var got time.Duration
	for attempt := 1; attempt <= 3; attempt++ {
		const n = 5000
		wall := make([]time.Duration, n)
		cpu := make([]time.Duration, n)
		_, haveCPU := threadCPU()
		hits := 0
		runtime.GC()
		for i := 0; i < n; i++ {
			c0, _ := threadCPU()
			start := time.Now()
			hits += evalRequest(s, traffic[i%len(traffic)])
			wall[i] = time.Since(start)
			c1, _ := threadCPU()
			cpu[i] = c1 - c0
		}
		if hits == 0 {
			t.Fatal("the benchmark traffic hit no rules")
		}
		wall50, wall99 := percentile(wall, 50), percentile(wall, 99)
		cpu50, cpu99 := percentile(cpu, 50), percentile(cpu, 99)
		t.Logf("200 rules, %d requests, %.1f hits/request: wall p50 %s p99 %s; cpu p50 %s p99 %s", n, float64(hits)/n,
			wall50, wall99, cpu50, cpu99)
		if raceEnabled {
			t.Skip("race detector on: latency not checked")
		}
		got = wall99
		if haveCPU {
			got = cpu99
		}
		if got <= time.Millisecond {
			return
		}
	}
	t.Fatalf("p99 %s is over the 1 ms budget for 200 rules", got)
}

func percentile(d []time.Duration, q int) time.Duration {
	sort.Slice(d, func(i, j int) bool { return d[i] < d[j] })
	return d[len(d)*q/100]
}

func BenchmarkEvaluate200(b *testing.B) {
	s := benchSet(b, 200)
	traffic := benchTraffic()
	d := make([]time.Duration, 0, b.N)
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		start := time.Now()
		evalRequest(s, traffic[i%len(traffic)])
		d = append(d, time.Since(start))
	}
	b.StopTimer()
	b.ReportMetric(float64(percentile(d, 99).Microseconds()), "p99-µs")
}
