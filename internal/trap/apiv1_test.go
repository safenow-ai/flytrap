package trap_test

import (
	"bufio"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"testing/fstest"
	"time"

	"github.com/safenow-ai/flytrap/internal/lab"
	"github.com/safenow-ai/flytrap/internal/model"
	"github.com/safenow-ai/flytrap/internal/rules"
	"github.com/safenow-ai/flytrap/internal/store"
	"github.com/safenow-ai/flytrap/internal/trap"
)

// call does one request; with jar cookies and optional headers. It returns the status, headers and body.
func call(t *testing.T, c *http.Client, method, u, body string, h map[string]string) (int, http.Header, string) {
	t.Helper()
	var rd io.Reader
	if body != "" {
		rd = strings.NewReader(body)
	}
	req, _ := http.NewRequest(method, u, rd)
	for k, v := range h {
		req.Header.Set(k, v)
	}
	if c == nil {
		c = http.DefaultClient
	}
	resp, err := c.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	b, _ := io.ReadAll(resp.Body)
	return resp.StatusCode, resp.Header, string(b)
}

func bearer(rg *lab.Range) map[string]string {
	return map[string]string{"Authorization": "Bearer " + rg.Client.Token}
}

func getJSON(t *testing.T, rg *lab.Range, path string, out any) {
	t.Helper()
	code, _, body := call(t, nil, "GET", rg.Client.Base+path, "", bearer(rg))
	if code != 200 {
		t.Fatalf("GET %s: %d %s", path, code, body)
	}
	if err := json.Unmarshal([]byte(body), out); err != nil {
		t.Fatalf("GET %s: %v in %.300s", path, err, body)
	}
}

type jar struct{ cookies []*http.Cookie }

func (j *jar) SetCookies(_ *url.URL, cs []*http.Cookie) { j.cookies = append(j.cookies[:0], cs...) }
func (j *jar) Cookies(*url.URL) []*http.Cookie          { return j.cookies }

func TestConsoleSessionAuthAndCSRF(t *testing.T) {
	rg := newRange(t, nil, nil)
	base := rg.Client.Base
	j := &jar{}
	c := &http.Client{Jar: j, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}

	if code, _, _ := call(t, c, "GET", base+"/api/v1/session", "", nil); code != 401 {
		t.Errorf("no session: %d", code)
	}
	if code, _, _ := call(t, c, "POST", base+"/api/v1/session", `{"token":"wrong"}`, nil); code != 401 {
		t.Errorf("wrong token: %d", code)
	}
	code, h, body := call(t, c, "POST", base+"/api/v1/session", `{"token":"`+rg.Client.Token+`"}`, nil)
	var sess struct {
		Authenticated bool       `json:"authenticated"`
		Method        string     `json:"method"`
		CSRF          string     `json:"csrf_token"`
		ExpiresAt     *time.Time `json:"expires_at"`
	}
	if err := json.Unmarshal([]byte(body), &sess); code != 200 || err != nil || !sess.Authenticated || sess.Method != "cookie" || sess.CSRF == "" ||
		sess.ExpiresAt == nil {
		t.Fatalf("login: %d %s", code, body)
	}
	sc := h.Get("Set-Cookie")
	for _, want := range []string{"flytrap_console=", "HttpOnly", "SameSite=Strict", "Path=/"} {
		if !strings.Contains(sc, want) {
			t.Errorf("cookie %q lacks %s", sc, want)
		}
	}
	if strings.Contains(sc, rg.Client.Token) {
		t.Error("the cookie carries the admin token")
	}
	code, _, body = call(t, c, "GET", base+"/api/v1/session", "", nil)
	if code != 200 || !strings.Contains(body, `"csrf_token":"`+sess.CSRF+`"`) {
		t.Errorf("session with cookie: %d %s", code, body)
	}
	if code, _, _ := call(t, c, "GET", base+"/api/v1/overview", "", nil); code != 200 {
		t.Errorf("read with cookie: %d", code)
	}
	// Writes need the CSRF header with a cookie session...
	if code, _, _ := call(t, c, "POST", base+"/api/v1/settings/test-alert", "", nil); code != 403 {
		t.Errorf("write without CSRF: %d", code)
	}
	if code, _, _ := call(t, c, "POST", base+"/api/v1/settings/test-alert", "", map[string]string{"X-Flytrap-CSRF": "nope"}); code != 403 {
		t.Errorf("write with a wrong CSRF token: %d", code)
	}
	code, _, body = call(t, c, "POST", base+"/api/v1/settings/test-alert", "", map[string]string{"X-Flytrap-CSRF": sess.CSRF})
	if code != 200 || !strings.Contains(body, `"incident_id":"inc_`) || !strings.Contains(body, `"channels":[]`) {
		t.Errorf("write with CSRF: %d %s", code, body)
	}
	// ...and must not come from another site.
	if code, _, _ := call(t, c, "GET", base+"/api/v1/overview", "", map[string]string{"Sec-Fetch-Site": "cross-site"}); code != 403 {
		t.Errorf("cross-site read: %d", code)
	}
	// Bearer needs no CSRF header.
	if code, _, body := call(t, nil, "POST", base+"/api/v1/settings/test-alert", "", bearer(rg)); code != 200 {
		t.Errorf("bearer write: %d %s", code, body)
	}
	if code, _, body := call(t, nil, "GET", base+"/api/v1/session", "", bearer(rg)); code != 200 || !strings.Contains(body, `"method":"bearer"`) {
		t.Errorf("bearer session: %d %s", code, body)
	}
	// A forged or tampered cookie is refused.
	forged := &jar{cookies: []*http.Cookie{{Name: "flytrap_console", Value: rg.Client.Token}}}
	if code, _, _ := call(t, &http.Client{Jar: forged}, "GET", base+"/api/v1/overview", "", nil); code != 401 {
		t.Errorf("cookie holding the token itself: %d", code)
	}
	// Logout revokes the cookie even if a client keeps it.
	kept := append([]*http.Cookie(nil), j.cookies...)
	if code, _, _ := call(t, c, "DELETE", base+"/api/v1/session", "", map[string]string{"X-Flytrap-CSRF": sess.CSRF}); code != 204 {
		t.Errorf("logout: %d", code)
	}
	if code, _, _ := call(t, &http.Client{Jar: &jar{cookies: kept}}, "GET", base+"/api/v1/overview", "", nil); code != 401 {
		t.Errorf("revoked cookie still works: %d", code)
	}
	// The login link printed by flytrap up sets the cookie and goes to the console.
	j2 := &jar{}
	c2 := &http.Client{Jar: j2, CheckRedirect: c.CheckRedirect}
	code, h, _ = call(t, c2, "GET", base+"/login?token="+rg.Client.Token, "", nil)
	if code != http.StatusSeeOther || h.Get("Location") != "/" || len(j2.cookies) == 0 {
		t.Errorf("login link: %d %v", code, h)
	}
	if code, _, _ := call(t, c2, "GET", base+"/api/v1/session", "", nil); code != 200 {
		t.Errorf("session from the login link: %d", code)
	}
	// Brute force is limited per address.
	for i := 0; i < 12; i++ {
		code, _, _ = call(t, nil, "POST", base+"/api/v1/session", `{"token":"guess"}`, nil)
	}
	if code != 429 {
		t.Errorf("after 12 failed logins: %d", code)
	}
}

// seed records events from several sources: probes, decoy touches and rule hits.
func seed(t *testing.T, rg *lab.Range) (decoyID string) {
	t.Helper()
	ds, err := rg.Store.ListDecoys(store.DecoyFilter{Statuses: []string{model.StatusActive}})
	if err != nil || len(ds) == 0 {
		t.Fatal("no decoys")
	}
	decoyID = ds[0].ID
	base := time.Now().UTC().Add(-time.Minute)
	for i := 0; i < 12; i++ {
		ip := fmt.Sprintf("198.51.100.%d", i%3)
		e := model.Event{Kind: "probe", Protocol: "http", SourceIP: ip, UserAgent: "python-httpx/0.27.0", Method: "GET",
			Path: fmt.Sprintf("/probe-%d", i), Time: base.Add(time.Duration(i) * time.Second)}
		switch i % 4 {
		case 1:
			e.Kind, e.DecoyID = model.KindBeacon, decoyID
		case 2:
			e.Kind = "rule-hit"
			e.Detail = map[string]any{"rule": "FT-1203", "name": "Secret-file sweep", "severity": "high", "action": "misdirect",
				"simulated": i == 2, "evidence": []string{"scanner"}, "score": 1.0}
		}
		if _, err := rg.Server.Record(e); err != nil {
			t.Fatal(err)
		}
	}
	return decoyID
}

type apiEv struct {
	ID         int64          `json:"id"`
	Kind       string         `json:"kind"`
	SourceIP   string         `json:"source_ip"`
	DecoyID    string         `json:"decoy_id"`
	IncidentID string         `json:"incident_id"`
	Path       string         `json:"path"`
	Label      string         `json:"label"`
	Detail     map[string]any `json:"detail"`
	Headers    map[string]any `json:"headers"`
	Time       time.Time      `json:"time"`
}

type eventPage struct {
	Items      []apiEv `json:"items"`
	NextCursor *string `json:"next_cursor"`
}

func TestEventsPaginationAndFilters(t *testing.T) {
	rg := newRange(t, nil, nil)
	decoyID := seed(t, rg)
	var all eventPage
	getJSON(t, rg, "/api/v1/events?limit=500", &all)
	if len(all.Items) != 12 || all.NextCursor != nil {
		t.Fatalf("all events: %d, cursor %v", len(all.Items), all.NextCursor)
	}
	// Page through 5 at a time: every event once, newest first.
	seen := map[int64]bool{}
	var last time.Time
	cursor := ""
	pages := 0
	for {
		var p eventPage
		getJSON(t, rg, "/api/v1/events?limit=5&cursor="+url.QueryEscape(cursor), &p)
		pages++
		for _, e := range p.Items {
			if seen[e.ID] {
				t.Fatalf("event %d twice", e.ID)
			}
			seen[e.ID] = true
			if !last.IsZero() && e.Time.After(last) {
				t.Fatalf("not newest first")
			}
			last = e.Time
			if e.Headers == nil || e.Detail == nil {
				t.Errorf("event %d: nil headers/detail", e.ID)
			}
		}
		if p.NextCursor == nil {
			break
		}
		cursor = *p.NextCursor
	}
	if len(seen) != 12 || pages != 3 {
		t.Errorf("paged %d events in %d pages", len(seen), pages)
	}
	check := func(q string, want int, ok func(e apiEv) bool) {
		t.Helper()
		var p eventPage
		getJSON(t, rg, "/api/v1/events?limit=500&"+q, &p)
		if len(p.Items) != want {
			t.Errorf("%s: %d events, want %d", q, len(p.Items), want)
		}
		for _, e := range p.Items {
			if !ok(e) {
				t.Errorf("%s: event %+v does not match", q, e)
			}
		}
	}
	type ev = apiEv
	check("kind=rule-hit", 3, func(e ev) bool { return e.Kind == "rule-hit" })
	check("kind=probe,beacon", 9, func(e ev) bool { return e.Kind == "probe" || e.Kind == "beacon" })
	check("rule=FT-1203", 3, func(e ev) bool { return e.Detail["rule"] == "FT-1203" })
	check("rule=FT-9999", 0, nil)
	check("decoy="+decoyID, 3, func(e ev) bool { return e.DecoyID == decoyID })
	check("source=198.51.100.1", 4, func(e ev) bool { return e.SourceIP == "198.51.100.1" })
	check("q=PROBE-1", 3, func(e ev) bool { return strings.HasPrefix(e.Path, "/probe-1") }) // probe-1, -10, -11
	check("q=sweep", 3, func(e ev) bool { return e.Kind == "rule-hit" })
	check("q=100%25", 0, nil) // LIKE wildcards are literal
	from := all.Items[5].Time.Format(time.RFC3339Nano)
	to := all.Items[1].Time.Format(time.RFC3339Nano)
	check("from="+url.QueryEscape(from)+"&to="+url.QueryEscape(to), 4, func(e ev) bool { return true })
	label := all.Items[0].Label
	if label == "" {
		t.Fatal("events carry no incident label")
	}
	var lp eventPage
	getJSON(t, rg, "/api/v1/events?limit=500&label="+label, &lp)
	if len(lp.Items) == 0 {
		t.Errorf("label=%s matched nothing", label)
	}
	for _, q := range []string{"limit=0", "limit=501", "cursor=bogus", "from=yesterday", "label=robot"} {
		if code, _, body := call(t, nil, "GET", rg.Client.Base+"/api/v1/events?"+q, "", bearer(rg)); code != 400 ||
			!strings.Contains(body, `"error"`) {
			t.Errorf("%s: %d %s", q, code, body)
		}
	}
}

type incidentPage struct {
	Items []struct {
		ID          string            `json:"id"`
		SourceIP    string            `json:"source_ip"`
		LastSeen    time.Time         `json:"last_seen"`
		RuleHits    int               `json:"rule_hits"`
		Test        bool              `json:"test"`
		DecoyIDs    []string          `json:"decoy_ids"`
		Attribution map[string]string `json:"attribution"`
		Verdict     struct {
			Label    string   `json:"label"`
			Evidence []string `json:"evidence"`
		} `json:"verdict"`
	} `json:"items"`
	NextCursor *string `json:"next_cursor"`
}

func TestIncidentsPaginationAndDetail(t *testing.T) {
	rg := newRange(t, nil, nil)
	seed(t, rg)
	if _, err := rg.Client.Test(); err != nil { // a test incident, excluded by default
		t.Fatal(err)
	}
	var all incidentPage
	getJSON(t, rg, "/api/v1/incidents", &all)
	if len(all.Items) != 3 {
		t.Fatalf("incidents = %d", len(all.Items))
	}
	var withTest incidentPage
	getJSON(t, rg, "/api/v1/incidents?include_test=true", &withTest)
	if len(withTest.Items) != 4 {
		t.Errorf("with test: %d", len(withTest.Items))
	}
	seen := map[string]bool{}
	cursor := ""
	for {
		var p incidentPage
		getJSON(t, rg, "/api/v1/incidents?limit=2&cursor="+url.QueryEscape(cursor), &p)
		for _, in := range p.Items {
			if seen[in.ID] {
				t.Fatalf("incident %s twice", in.ID)
			}
			seen[in.ID] = true
			if in.DecoyIDs == nil || in.Attribution == nil || in.Verdict.Evidence == nil {
				t.Errorf("nil list/map in %+v", in)
			}
		}
		if p.NextCursor == nil {
			break
		}
		cursor = *p.NextCursor
	}
	if len(seen) != 3 {
		t.Errorf("paged %d incidents", len(seen))
	}
	var q incidentPage
	getJSON(t, rg, "/api/v1/incidents?q=198.51.100.2", &q)
	if len(q.Items) != 1 || q.Items[0].SourceIP != "198.51.100.2" || q.Items[0].RuleHits != 1 {
		t.Fatalf("q: %+v", q.Items)
	}
	lbl := q.Items[0].Verdict.Label
	var byLabel incidentPage
	getJSON(t, rg, "/api/v1/incidents?label="+lbl, &byLabel)
	for _, in := range byLabel.Items {
		if in.Verdict.Label != lbl {
			t.Errorf("label filter returned %s", in.Verdict.Label)
		}
	}
	var det struct {
		Incident struct {
			ID string `json:"id"`
		} `json:"incident"`
		Events          []map[string]any `json:"events"`
		EventsTruncated bool             `json:"events_truncated"`
		Decoys          []map[string]any `json:"decoys"`
		RuleHits        []struct {
			Rule      string `json:"rule"`
			Name      string `json:"name"`
			Action    string `json:"action"`
			Simulated bool   `json:"simulated"`
			Count     int    `json:"count"`
		} `json:"rule_hits"`
		Verdict     map[string]any `json:"verdict"`
		Attribution struct {
			SelfReported map[string]string `json:"self_reported"`
			Verified     bool              `json:"verified"`
		} `json:"attribution"`
		Sessions []any `json:"sessions"`
	}
	getJSON(t, rg, "/api/v1/incidents/"+q.Items[0].ID, &det)
	if det.Incident.ID != q.Items[0].ID || len(det.Events) != 4 || det.EventsTruncated || len(det.RuleHits) != 1 ||
		det.RuleHits[0].Name != "Secret-file sweep" || det.RuleHits[0].Count != 1 || det.Sessions == nil || det.Attribution.SelfReported == nil ||
		det.Verdict["label"] != lbl {
		t.Errorf("detail = %+v", det)
	}
	if code, _, _ := call(t, nil, "GET", rg.Client.Base+"/api/v1/incidents/inc_NOPE", "", bearer(rg)); code != 404 {
		t.Errorf("unknown incident: %d", code)
	}
}

func TestOverviewDecoysSettings(t *testing.T) {
	rg := newRange(t, nil, nil)
	decoyID := seed(t, rg)
	var ov struct {
		Range         string `json:"range"`
		BucketSeconds int    `json:"bucket_seconds"`
		Totals        struct {
			Events       int `json:"events"`
			Incidents    int `json:"incidents"`
			DecoyTouches int `json:"decoy_touches"`
			RuleHits     int `json:"rule_hits"`
			Misdirected  int `json:"misdirected"`
		} `json:"totals"`
		Series []struct {
			Events       int `json:"events"`
			DecoyTouches int `json:"decoy_touches"`
			RuleHits     int `json:"rule_hits"`
		} `json:"series"`
		TopSources []map[string]any `json:"top_sources"`
		TopRules   []struct {
			Rule string `json:"rule"`
			Hits int    `json:"hits"`
		} `json:"top_rules"`
		TopDecoys       []map[string]any `json:"top_decoys"`
		LatestIncidents []map[string]any `json:"latest_incidents"`
	}
	for rng, n := range map[string]int{"1h": 12, "24h": 24, "7d": 28, "30d": 30} {
		getJSON(t, rg, "/api/v1/overview?range="+rng, &ov)
		if ov.Range != rng || len(ov.Series) != n {
			t.Errorf("%s: %d buckets", rng, len(ov.Series))
		}
		sum, rh := 0, 0
		for _, b := range ov.Series {
			sum += b.Events
			rh += b.RuleHits
		}
		if sum != 12 || rh != 3 {
			t.Errorf("%s: series sums %d events, %d rule hits", rng, sum, rh)
		}
	}
	getJSON(t, rg, "/api/v1/overview?range=1h", &ov)
	if ov.Totals.Events != 12 || ov.Totals.Incidents != 3 || ov.Totals.DecoyTouches != 3 || ov.Totals.RuleHits != 3 || ov.Totals.Misdirected != 2 {
		t.Errorf("totals = %+v", ov.Totals)
	}
	if len(ov.TopSources) != 3 || len(ov.TopRules) != 1 || ov.TopRules[0].Hits != 3 || len(ov.TopDecoys) != 1 || ov.TopDecoys[0]["decoy_id"] != decoyID ||
		len(ov.LatestIncidents) != 3 {
		t.Errorf("tops = %+v %+v %+v", ov.TopSources, ov.TopRules, ov.TopDecoys)
	}
	if code, _, _ := call(t, nil, "GET", rg.Client.Base+"/api/v1/overview?range=2h", "", bearer(rg)); code != 400 {
		t.Errorf("bad range: %d", code)
	}
	var ds struct {
		Items []struct {
			ID          string     `json:"id"`
			Source      string     `json:"source"`
			Touches     int        `json:"touches"`
			LastTouched *time.Time `json:"last_touched"`
			Tokens      any        `json:"tokens"`
			Inserted    any        `json:"inserted"`
		} `json:"items"`
	}
	getJSON(t, rg, "/api/v1/decoys", &ds)
	if len(ds.Items) != rg.Planted {
		t.Errorf("decoys = %d, planted %d", len(ds.Items), rg.Planted)
	}
	for _, d := range ds.Items {
		if d.Tokens != nil || d.Inserted != nil {
			t.Errorf("decoy %s leaks values", d.ID)
		}
		if d.ID == decoyID && (d.Touches != 3 || d.LastTouched == nil || d.Source != "planted") {
			t.Errorf("touched decoy = %+v", d)
		}
	}
	getJSON(t, rg, "/api/v1/decoys?source=gateway", &ds)
	if len(ds.Items) != 0 {
		t.Errorf("gateway decoys = %d", len(ds.Items))
	}
	var st map[string]any
	getJSON(t, rg, "/api/v1/settings", &st)
	for _, k := range []string{"version", "uptime_s", "trap", "admin", "alerts", "retention_days", "gateway", "rules"} {
		if _, ok := st[k]; !ok {
			t.Errorf("settings lack %s", k)
		}
	}
	var rl struct {
		Items  []any `json:"items"`
		Loaded bool  `json:"loaded"`
		Feed   any   `json:"feed"`
	}
	getJSON(t, rg, "/api/v1/rules", &rl)
	if rl.Items == nil || rl.Loaded || rl.Feed != nil {
		t.Errorf("rules without engine = %+v", rl)
	}
	for _, p := range []string{"/api/v1/rules/feed"} {
		if code, _, _ := call(t, nil, "GET", rg.Client.Base+p, "", bearer(rg)); code != 503 {
			t.Errorf("%s without feed: %d", p, code)
		}
	}
	if code, _, body := call(t, nil, "GET", rg.Client.Base+"/api/v1/nope", "", bearer(rg)); code != 404 || !strings.Contains(body, `"error"`) {
		t.Errorf("unknown endpoint: %d %s", code, body)
	}
}

func TestStreamEventsAndRuleHits(t *testing.T) {
	rg := newRange(t, nil, nil)
	req, _ := http.NewRequest("GET", rg.Client.Base+"/api/v1/stream", nil)
	req.Header.Set("Authorization", "Bearer "+rg.Client.Token)
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	if ct := resp.Header.Get("Content-Type"); ct != "text/event-stream" {
		t.Fatalf("content type %q", ct)
	}
	got := make(chan [2]string, 20)
	go func() {
		sc := bufio.NewScanner(resp.Body)
		typ := ""
		for sc.Scan() {
			l := sc.Text()
			if v, ok := strings.CutPrefix(l, "event: "); ok {
				typ = v
			}
			if v, ok := strings.CutPrefix(l, "data: "); ok {
				got <- [2]string{typ, v}
			}
		}
	}()
	time.Sleep(50 * time.Millisecond)
	_, _ = rg.Server.Record(model.Event{Kind: "probe", Protocol: "http", SourceIP: "192.0.2.1", Path: "/x"})
	_, _ = rg.Server.Record(model.Event{Kind: "rule-hit", Protocol: "http", SourceIP: "192.0.2.1", Path: "/y",
		Detail: map[string]any{"rule": "C-x", "action": "log", "simulated": true}})
	want := map[string]bool{"event": false, "rule-hit": false, "incident": false}
	deadline := time.After(3 * time.Second)
	for !(want["event"] && want["rule-hit"] && want["incident"]) {
		select {
		case m := <-got:
			var v map[string]any
			if err := json.Unmarshal([]byte(m[1]), &v); err != nil {
				t.Fatalf("%s data: %v", m[0], err)
			}
			switch m[0] {
			case "event":
				want["event"] = v["kind"] == "probe" && v["label"] != nil
			case "rule-hit":
				want["rule-hit"] = v["kind"] == "rule-hit"
			case "incident":
				want["incident"] = v["source_ip"] == "192.0.2.1"
			}
		case <-deadline:
			t.Fatalf("stream got %v", want)
		}
	}
}

func TestSPAServing(t *testing.T) {
	fsys := fstest.MapFS{
		"index.html":               {Data: []byte("<!doctype html><html><div id=root></div></html>")},
		"assets/index-B2x9Qk1a.js": {Data: []byte("console.log(1)")},
		"assets/app-Cq3Zz_9-.css":  {Data: []byte("body{}")},
		"favicon.svg":              {Data: []byte("<svg/>")},
	}
	srv := httptest.NewServer(trap.SPAHandler(fsys))
	defer srv.Close()
	cases := []struct {
		path, cache, ctype string
		code               int
		index              bool
	}{
		{"/", "no-store", "text/html", 200, true},
		{"/incidents/inc_123", "no-store", "text/html", 200, true},
		{"/rules/managed", "no-store", "text/html", 200, true},
		{"/assets/index-B2x9Qk1a.js", "public, max-age=31536000, immutable", "javascript", 200, false},
		{"/assets/app-Cq3Zz_9-.css", "public, max-age=31536000, immutable", "text/css", 200, false},
		{"/favicon.svg", "no-cache", "image/svg+xml", 200, false},
		{"/assets/missing-AAAAAAAA.js", "no-store", "text/plain", 404, false},
		{"/../../etc/hosts.txt", "no-store", "text/plain", 404, false},
	}
	for _, c := range cases {
		code, h, body := call(t, nil, "GET", srv.URL+c.path, "", nil)
		if code != c.code || h.Get("Cache-Control") != c.cache || !strings.Contains(h.Get("Content-Type"), c.ctype) ||
			c.index != strings.Contains(body, "id=root") {
			t.Errorf("%s: %d cache=%q type=%q body=%.40q", c.path, code, h.Get("Cache-Control"), h.Get("Content-Type"), body)
		}
		if c.index && !strings.Contains(h.Get("Content-Security-Policy"), "default-src 'self'") {
			t.Errorf("%s: no CSP", c.path)
		}
	}
	if code, _, _ := call(t, nil, "POST", srv.URL+"/", "", nil); code != 405 {
		t.Errorf("POST /: %d", code)
	}
}

// fakeRules is a rules engine whose effective values come from the stored overrides.
type fakeRules struct {
	st      *store.Store
	reloads int
}

func (f *fakeRules) Evaluate(string, rules.Request, rules.Session, rules.Decoy) []rules.Hit {
	return nil
}
func (f *fakeRules) Reload() error { f.reloads++; return nil }
func (f *fakeRules) Rules() []rules.RuleInfo {
	ovs, _ := f.st.RuleOverrides()
	var out []rules.RuleInfo
	for _, id := range []string{"FT-1203", "C-mine"} {
		ri := rules.RuleInfo{ID: id, Version: 1, Name: "rule " + id, Severity: "high", Phase: "request", Source: rules.SourceFor(id),
			Action: "misdirect", Mode: "log", Enabled: true, DefaultAction: "misdirect", DefaultMode: "log"}
		if o, ok := ovs[id]; ok {
			o := o
			ri.Override = &o
			if o.Action != nil {
				ri.Action = *o.Action
			}
			if o.Mode != nil {
				ri.Mode = *o.Mode
			}
			if o.Enabled != nil {
				ri.Enabled = *o.Enabled
			}
		}
		out = append(out, ri)
	}
	return out
}

func TestRulesAPIOverrides(t *testing.T) {
	rg := newRange(t, nil, nil)
	eng := &fakeRules{st: rg.Store}
	rg.Server.SetRules(eng)
	_, _ = rg.Server.Record(model.Event{Kind: "rule-hit", Protocol: "http", SourceIP: "192.0.2.9", Detail: map[string]any{"rule": "FT-1203"}})
	var rl struct {
		Items []struct {
			ID       string         `json:"id"`
			Action   string         `json:"action"`
			Mode     string         `json:"mode"`
			Hits     int            `json:"hits_24h"`
			Override map[string]any `json:"override"`
			Tags     []string       `json:"tags"`
		} `json:"items"`
		GlobalMode string `json:"global_mode"`
		Loaded     bool   `json:"loaded"`
	}
	getJSON(t, rg, "/api/v1/rules", &rl)
	if !rl.Loaded || len(rl.Items) != 2 || rl.Items[0].Hits != 1 || rl.Items[0].Override != nil || rl.Items[0].Tags == nil || rl.GlobalMode != "enforce" {
		t.Fatalf("rules = %+v", rl)
	}
	patch := func(id, body string, h map[string]string) (int, string) {
		code, _, out := call(t, nil, "PATCH", rg.Client.Base+"/api/v1/rules/"+id, body, h)
		return code, out
	}
	code, out := patch("FT-1203", `{"mode":"enforce","action":"block"}`, bearer(rg))
	if code != 200 || !strings.Contains(out, `"mode":"enforce"`) || !strings.Contains(out, `"action":"block"`) ||
		!strings.Contains(out, `"override":{"enabled":null,"action":"block","mode":"enforce"}`) {
		t.Fatalf("patch: %d %s", code, out)
	}
	// An omitted field stays; null removes that field's override.
	code, out = patch("FT-1203", `{"action":null}`, bearer(rg))
	if code != 200 || !strings.Contains(out, `"override":{"enabled":null,"action":null,"mode":"enforce"}`) || !strings.Contains(out, `"action":"misdirect"`) {
		t.Errorf("patch null: %d %s", code, out)
	}
	if o, err := rg.Store.RuleOverride("FT-1203"); err != nil || o.Mode == nil || *o.Mode != "enforce" || o.Action != nil {
		t.Errorf("stored override = %+v %v", o, err)
	}
	if eng.reloads != 2 {
		t.Errorf("engine reloaded %d times", eng.reloads)
	}
	for body, want := range map[string]int{`{"action":"nuke"}`: 400, `{"mode":"maybe"}`: 400, `{"enabled":"yes"}`: 400, `{"color":"red"}`: 400, `[`: 400} {
		if code, out := patch("FT-1203", body, bearer(rg)); code != want {
			t.Errorf("%s: %d %s", body, code, out)
		}
	}
	if code, _ := patch("FT-0000", `{"mode":"log"}`, bearer(rg)); code != 404 {
		t.Errorf("unknown rule: %d", code)
	}
	if code, _ := patch("C-mine", `{"enabled":false}`, nil); code != 401 {
		t.Errorf("unauthenticated patch: %d", code)
	}
}

func TestGatewayReportAndMetrics(t *testing.T) {
	rg := newRange(t, nil, nil)
	ds, _ := rg.Store.ListDecoys(store.DecoyFilter{Statuses: []string{model.StatusActive}})
	buckets := make([]uint64, 80)
	buckets[10] = 100
	rep := trap.GatewayReport{
		Instance: trap.GatewayInstance{ID: "gw-a", Version: "test", Mode: "remote", Listen: ":8080", StartedAt: time.Now(), RPS: 2.5, Sessions: 7,
			Requests: 100, Actions: map[string]uint64{"pass": 98, "decoy": 2}, Overhead: buckets, Upstream: buckets,
			Routes: []trap.GatewayRoute{{Upstream: "http://app:3000", Healthy: true}}},
		Events: []model.Event{{Kind: "virtual-decoy", Protocol: "http", SourceIP: "203.0.113.50", UserAgent: "curl/8", Path: "/.env",
			DecoyID: ds[0].ID, Detail: map[string]any{"route": "/.env", "served_because": "upstream_404",
				"session": map[string]any{"id": "h_abc", "requests": 3, "decoy_hits": 1, "age_s": 12}}}},
	}
	b, _ := json.Marshal(rep)
	code, _, out := call(t, nil, "POST", rg.Client.Base+"/api/v1/gateway/report", string(b), bearer(rg))
	var res trap.GatewayReportResult
	if err := json.Unmarshal([]byte(out), &res); code != 200 || err != nil || len(res.Results) != 1 || res.Results[0].IncidentID == "" ||
		res.Results[0].Label == "" {
		t.Fatalf("report: %d %s", code, out)
	}
	var det struct {
		Sessions []struct {
			ID        string `json:"id"`
			Gateway   string `json:"gateway"`
			Requests  int    `json:"requests"`
			DecoyHits int    `json:"decoy_hits"`
		} `json:"sessions"`
		Decoys []map[string]any `json:"decoys"`
	}
	getJSON(t, rg, "/api/v1/incidents/"+res.Results[0].IncidentID, &det)
	if len(det.Sessions) != 1 || det.Sessions[0].ID != "h_abc" || det.Sessions[0].Gateway != "gw-a" || det.Sessions[0].DecoyHits != 1 ||
		len(det.Decoys) != 1 {
		t.Errorf("incident after report = %+v", det)
	}
	var gw struct {
		Configured bool `json:"configured"`
		Instances  []struct {
			ID    string `json:"id"`
			Stale bool   `json:"stale"`
		} `json:"instances"`
		RPS        float64                    `json:"rps"`
		Sessions   int                        `json:"sessions"`
		Actions    map[string]uint64          `json:"actions"`
		OverheadMS struct{ P50, P99 float64 } `json:"overhead_ms"`
		Routes     []trap.GatewayRoute        `json:"routes"`
	}
	getJSON(t, rg, "/api/v1/gateway", &gw)
	if !gw.Configured || len(gw.Instances) != 1 || gw.Instances[0].Stale || gw.RPS != 2.5 || gw.Sessions != 7 || gw.Actions["decoy"] != 2 ||
		gw.Actions["block"] != 0 || gw.OverheadMS.P99 <= 0 || len(gw.Routes) != 1 {
		t.Errorf("gateway = %+v", gw)
	}
	code, h, body := call(t, nil, "GET", rg.Client.Base+"/metrics", "", nil)
	if code != 200 || !strings.HasPrefix(h.Get("Content-Type"), "text/plain") {
		t.Fatalf("metrics: %d", code)
	}
	for _, want := range []string{`flytrap_events_total{kind="virtual-decoy"} 1`, "flytrap_up 1", `flytrap_decoys{status="active"}`,
		"flytrap_gateway_instances 1", "flytrap_build_info{version="} {
		if !strings.Contains(body, want) {
			t.Errorf("metrics lack %q", want)
		}
	}
	for _, p := range []string{"/healthz", "/readyz"} {
		if code, _, _ := call(t, nil, "GET", rg.Client.Base+p, "", nil); code != 200 {
			t.Errorf("%s: %d", p, code)
		}
	}
}
