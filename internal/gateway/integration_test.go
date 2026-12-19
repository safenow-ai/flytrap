package gateway_test

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"regexp"
	"sort"
	"strings"
	"testing"
	"time"

	"github.com/safenow-ai/flytrap/internal/client"
	"github.com/safenow-ai/flytrap/internal/config"
	"github.com/safenow-ai/flytrap/internal/feed"
	"github.com/safenow-ai/flytrap/internal/gateway"
	"github.com/safenow-ai/flytrap/internal/lab"
	"github.com/safenow-ai/flytrap/internal/model"
	"github.com/safenow-ai/flytrap/internal/rules"
)

func startGateway(t testing.TB, upstream string, o gateway.Options) *gateway.Gateway {
	t.Helper()
	cfg := config.Default().Gateway
	cfg.Upstream = upstream
	cfg.AdminListen = ""
	cfg.ID = "gw-it"
	cfg.TrapURL = o.Config.TrapURL
	o.Config = cfg
	g, err := gateway.New(o)
	if err != nil {
		t.Fatal(err)
	}
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	if err := g.Serve(ln); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		_ = g.Shutdown(ctx)
	})
	return g
}

// End to end against a real trap server: a gateway decoy is a tracked decoy touch, and the
// credentials it hands out lead into the trap.
func TestGatewayWithTrapServer(t *testing.T) {
	rg, err := lab.NewRange(lab.RangeOptions{TarpitMin: 10 * time.Millisecond, TarpitMax: 20 * time.Millisecond})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(rg.Close)
	app := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/" {
			fmt.Fprint(w, "shop home")
			return
		}
		http.NotFound(w, r)
	}))
	defer app.Close()
	cl := &client.Client{Base: rg.Client.Base, Token: rg.Client.Token, HTTP: &http.Client{Timeout: 10 * time.Second}}
	// The range's config is not filled from a file, so tell the gateway where the trap answers.
	o := gateway.Options{Backend: gateway.ClientBackend{C: cl}, Mode: "in-process"}
	o.Config.TrapURL = rg.TrapURL
	g := startGateway(t, app.URL, o)
	deadline := time.Now().Add(5 * time.Second)
	for !g.DecoysReady() && time.Now().Before(deadline) {
		time.Sleep(20 * time.Millisecond)
	}
	if !g.DecoysReady() {
		t.Fatal("decoys not ready")
	}
	base := "http://" + g.Addr()
	get := func(p string) (int, string) {
		req, _ := http.NewRequest("GET", base+p, nil)
		req.Header.Set("User-Agent", "python-httpx/0.27.0")
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		defer resp.Body.Close()
		b, _ := io.ReadAll(resp.Body)
		return resp.StatusCode, string(b)
	}
	if code, body := get("/"); code != 200 || body != "shop home" {
		t.Fatalf("app: %d %q", code, body)
	}
	code, env := get("/.env")
	if code != 200 || !strings.Contains(env, "INTERNAL_API_TOKEN=") {
		t.Fatalf("/.env: %d %q", code, env)
	}
	// The decoy is in the manifest as a gateway decoy, and the fetch was recorded as its touch.
	var touched *model.Decoy
	waitUntil(t, "decoy touch", func() bool {
		evs, _ := rg.Store.RecentEvents(20)
		for _, e := range evs {
			if e.Kind == gateway.KindVirtualDecoy && e.DecoyID != "" && e.IncidentID != "" {
				touched, _ = rg.Store.GetDecoy(e.DecoyID)
				return touched != nil && touched.LastTrippedAt != nil
			}
		}
		return false
	})
	if touched.Mode != "gateway" || touched.Location != "gateway:/.env" {
		t.Errorf("decoy = %+v", touched)
	}
	// The token from the served .env opens the trap's fake secrets API: a chained touch.
	tok := regexp.MustCompile(`INTERNAL_API_TOKEN=(\S+)`).FindStringSubmatch(env)[1]
	apiURL := regexp.MustCompile(`INTERNAL_API_URL=(\S+)`).FindStringSubmatch(env)[1]
	req, _ := http.NewRequest("GET", apiURL+"/v1/sys/health", nil)
	req.Header.Set("Authorization", "Bearer "+tok)
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != 200 {
		t.Fatalf("fake API: %d", resp.StatusCode)
	}
	waitUntil(t, "API event on the same decoy", func() bool {
		evs, _ := rg.Store.RecentEvents(20)
		for _, e := range evs {
			if e.Kind == model.KindAPI && e.DecoyID == touched.ID {
				return true
			}
		}
		return false
	})
	// A second gateway on the same server reuses the decoys instead of minting new ones.
	before, _ := rg.Client.Manifest()
	g2 := startGateway(t, app.URL, o)
	waitUntil(t, "second gateway decoys", g2.DecoysReady)
	after, _ := rg.Client.Manifest()
	if len(after) != len(before) {
		t.Errorf("second gateway minted %d new decoys", len(after)-len(before))
	}
	// The gateway reports its stats to the console API.
	waitUntil(t, "gateway in the console", func() bool {
		req, _ := http.NewRequest("GET", rg.Client.Base+"/api/v1/gateway", nil)
		req.Header.Set("Authorization", "Bearer "+rg.Client.Token)
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			return false
		}
		defer resp.Body.Close()
		var v struct {
			Instances []struct {
				ID       string `json:"id"`
				Requests uint64 `json:"requests"`
			} `json:"instances"`
		}
		_ = json.NewDecoder(resp.Body).Decode(&v)
		return len(v.Instances) >= 1 && v.Instances[0].Requests >= 2
	})
}

func waitUntil(t *testing.T, what string, cond func() bool) {
	t.Helper()
	deadline := time.Now().Add(15 * time.Second)
	for time.Now().Before(deadline) {
		if cond() {
			return
		}
		time.Sleep(25 * time.Millisecond)
	}
	t.Fatalf("timed out waiting for %s", what)
}

// realEngine loads the managed rules embedded in the binary (nil when that fails).
func realEngine(tb testing.TB) rules.Engine {
	home, err := os.MkdirTemp("", "flytrap-bench-")
	if err != nil {
		tb.Fatal(err)
	}
	tb.Cleanup(func() { os.RemoveAll(home) })
	cfg := config.Default()
	cfg.Home = home
	cfg.Rules.Feed.AutoUpdate = false
	m, err := feed.FromConfig(cfg)
	if err != nil {
		tb.Logf("rules: %v", err)
		return nil
	}
	eng, err := feed.Engine(cfg, m, nil)
	if eng == nil {
		tb.Logf("rules: %v", err)
		return nil
	}
	return eng
}

// BenchmarkOverhead measures what the gateway adds to a request: the same request straight to the
// app and through the gateway (with the embedded managed rules and decoy routes), reported as
// p50/p99 latency, plus the gateway's own overhead measurement (rules, sessions, proxying; it
// excludes the extra network hop).
func BenchmarkOverhead(b *testing.B) {
	app := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = io.WriteString(w, `{"ok":true,"items":[1,2,3]}`)
	}))
	defer app.Close()
	eng := realEngine(b)
	n := 0
	if eng != nil {
		n = len(eng.Rules())
	}
	g := startGateway(b, app.URL, gateway.Options{Engine: eng})
	bare := startGateway(b, app.URL, gateway.Options{})
	hc := &http.Client{Transport: &http.Transport{MaxIdleConnsPerHost: 16}}
	run := func(b *testing.B, url string) {
		lat := make([]time.Duration, 0, b.N)
		for i := 0; i < b.N; i++ {
			req, _ := http.NewRequest("GET", url+fmt.Sprintf("/api/products?page=%d", i%50), nil)
			req.Header.Set("User-Agent", "Mozilla/5.0 (X11; Linux x86_64) Chrome/131.0")
			req.Header.Set("Accept", "application/json")
			req.Header.Set("Accept-Language", "en-US,en;q=0.9")
			start := time.Now()
			resp, err := hc.Do(req)
			if err != nil {
				b.Fatal(err)
			}
			_, _ = io.Copy(io.Discard, resp.Body)
			resp.Body.Close()
			lat = append(lat, time.Since(start))
		}
		sort.Slice(lat, func(i, j int) bool { return lat[i] < lat[j] })
		b.ReportMetric(float64(lat[len(lat)/2].Microseconds()), "p50-µs")
		b.ReportMetric(float64(lat[len(lat)*99/100].Microseconds()), "p99-µs")
	}
	b.Run("direct", func(b *testing.B) { run(b, app.URL) })
	b.Run("gateway-norules", func(b *testing.B) {
		run(b, "http://"+bare.Addr())
		p50, p99 := bare.Overhead()
		b.ReportMetric(float64(p50)/1e3, "overhead-p50-µs")
		b.ReportMetric(float64(p99)/1e3, "overhead-p99-µs")
	})
	b.Run(fmt.Sprintf("gateway-%drules", n), func(b *testing.B) {
		run(b, "http://"+g.Addr())
		p50, p99 := g.Overhead()
		b.ReportMetric(float64(p50)/1e3, "overhead-p50-µs")
		b.ReportMetric(float64(p99)/1e3, "overhead-p99-µs")
	})
}

func TestRemoteOverrides(t *testing.T) {
	up := true
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if !up || r.Header.Get("Authorization") != "Bearer tok" {
			http.Error(w, `{"error":"down"}`, http.StatusServiceUnavailable)
			return
		}
		fmt.Fprint(w, `{"items":[{"id":"FT-1203","override":{"enabled":null,"action":"block","mode":"enforce"}},{"id":"C-x","override":null}]}`)
	}))
	defer srv.Close()
	ro := &gateway.RemoteOverrides{C: &client.Client{Base: srv.URL, Token: "tok", HTTP: http.DefaultClient}}
	m, err := ro.RuleOverrides()
	if err != nil || len(m) != 1 || *m["FT-1203"].Mode != "enforce" || *m["FT-1203"].Action != "block" || m["FT-1203"].Enabled != nil {
		t.Fatalf("overrides = %+v, %v", m, err)
	}
	up = false
	if m2, err := ro.RuleOverrides(); err != nil || len(m2) != 1 {
		t.Errorf("during an outage: %+v, %v", m2, err)
	}
}
