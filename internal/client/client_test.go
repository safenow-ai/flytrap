package client_test

import (
	"net/http"
	"net/http/httptest"
	"net/http/httputil"
	"net/url"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/safenow-ai/flytrap/internal/client"
	"github.com/safenow-ai/flytrap/internal/config"
	"github.com/safenow-ai/flytrap/internal/lab"
	"github.com/safenow-ai/flytrap/internal/plant"
	"github.com/safenow-ai/flytrap/internal/trap"
	"github.com/safenow-ai/flytrap/internal/watch"
)

// A trap server reached through a path prefix (FLYTRAP_SERVER=https://host/some/prefix, e.g. behind a
// proxy that routes by path): every remote component goes through Client.do, which joins Base and
// the API path.
func TestBaseURLWithPathPrefix(t *testing.T) {
	rg, err := lab.NewRange(lab.RangeOptions{Mutate: func(c *config.Config) { c.Rules.Feed.AutoUpdate = false }})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(rg.Close)
	target, _ := url.Parse(rg.Client.Base)
	var seen, doubled atomic.Int64
	rp := httputil.NewSingleHostReverseProxy(target)
	// A plain handler (no ServeMux, which would clean "//" with a redirect): it sees paths as sent.
	proxy := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		rest, ok := strings.CutPrefix(r.URL.Path, "/some/prefix")
		if !ok || !strings.HasPrefix(rest, "/") {
			http.NotFound(w, r) // anything outside the prefix
			return
		}
		seen.Add(1)
		if strings.HasPrefix(rest, "//") {
			doubled.Add(1) // Base + path built a "//" (a trailing slash on Base not trimmed)
		}
		r.URL.Path, r.URL.RawPath = rest, ""
		rp.ServeHTTP(w, r)
	}))
	defer proxy.Close()

	for _, base := range []string{proxy.URL + "/some/prefix", proxy.URL + "/some/prefix/"} {
		cl := &client.Client{Base: base, Token: rg.Client.Token, HTTP: &http.Client{Timeout: 10 * time.Second}}
		before := seen.Load()
		st, err := cl.Status() // flytrap status
		if err != nil || st.Version == "" {
			t.Fatalf("%s: status: %+v, %v", base, st, err)
		}
		ds, err := cl.Manifest() // flytrap decoys, watch, remove
		if err != nil || len(ds) == 0 {
			t.Fatalf("%s: manifest: %d, %v", base, len(ds), err)
		}
		if got := watch.Targets(ds, "lab", nil); len(got) == 0 {
			t.Errorf("%s: no watch targets", base)
		}
		if _, err := cl.FileOpen(trap.FileOpen{Host: "nohost", Path: "/nope"}); err != nil && !strings.Contains(err.Error(), "/api/file-open") {
			t.Errorf("%s: file-open: %v", base, err)
		}
		if _, err := cl.Incidents(5); err != nil {
			t.Errorf("%s: incidents: %v", base, err)
		}
		if _, err := cl.RuleOverrides(); err != nil { // gateway
			t.Errorf("%s: rule overrides: %v", base, err)
		}
		if _, err := cl.GatewayReport(trap.GatewayReport{Instance: trap.GatewayInstance{ID: "gw-prefix"}}); err != nil {
			t.Errorf("%s: gateway report: %v", base, err)
		}
		// plant (dry run reserves nothing, but asks the server for materials)
		packs, err := plant.LoadPacks()
		if err != nil {
			t.Fatal(err)
		}
		dir := filepath.Join(t.TempDir(), "svc")
		if err := lab.WriteTarget(dir); err != nil {
			t.Fatal(err)
		}
		o := lab.PlantOptions(dir, rg.TrapURL, rg.PGAddr, "prefix-host", packs)
		if res, err := plant.Prepare(cl, o, false); err != nil || len(res.Rendered) == 0 {
			t.Errorf("%s: plant dry run: %v", base, err)
		}
		if _, err := plant.Remove(cl, plant.RemoveOptions{Root: dir, Host: "prefix-host"}); err != nil { // remove
			t.Errorf("%s: remove: %v", base, err)
		}
		if n := seen.Load() - before; n < 7 {
			t.Errorf("%s: only %d requests went through the prefix", base, n)
		}
	}
	if n := doubled.Load(); n > 0 {
		t.Errorf("%d requests had a double slash after the prefix", n)
	}
	// Without the prefix nothing answers: the requests above really used it.
	bad := &client.Client{Base: proxy.URL, Token: rg.Client.Token, HTTP: http.DefaultClient}
	if _, err := bad.Status(); !client.IsStatus(err, http.StatusNotFound) {
		t.Errorf("without the prefix: %v", err)
	}
}
