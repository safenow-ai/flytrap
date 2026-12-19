package rules

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/safenow-ai/flytrap/internal/store"
)

func ruleYAML(id, expr, action, mode string, extra ...string) string {
	return fmt.Sprintf("id: %s\nversion: 1\nname: test %s\nseverity: medium\nexpression: %q\naction: %s\nmode: %s\nevidence: [ai_agent]\nscore: 1.5\n%s",
		id, id, expr, action, mode, strings.Join(extra, "\n"))
}

func managed(files map[string]string) func() (ManagedSet, error) {
	return func() (ManagedSet, error) {
		ms := ManagedSet{Version: "2026.01.01.1", Files: map[string][]byte{}}
		for k, v := range files {
			ms.Files[k] = []byte(v)
		}
		return ms, nil
	}
}

func newSet(t *testing.T, o Options) *Set {
	t.Helper()
	s, err := New(o)
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	return s
}

func ids(hits []Hit) string {
	var out []string
	for _, h := range hits {
		tag := h.Action
		if h.Simulated {
			tag += "/sim"
		}
		out = append(out, h.RuleID+":"+tag)
	}
	return strings.Join(out, ",")
}

func TestDecidePrecedence(t *testing.T) {
	hits := []Hit{
		{RuleID: "FT-0001", Action: ActionLog, Severity: "high"},
		{RuleID: "FT-0002", Action: ActionMisdirect, Severity: "low"},
		{RuleID: "FT-0003", Action: ActionBlock, Severity: "low", Simulated: true},
		{RuleID: "FT-0004", Action: ActionTarpit, Severity: "low"},
		{RuleID: "FT-0005", Action: ActionTarpit, Severity: "critical"},
	}
	if a, w := Decide(hits); a != ActionTarpit || w.RuleID != "FT-0005" {
		t.Fatalf("got %s %v, want tarpit from FT-0005 (simulated block must not act; severity breaks ties)", a, w)
	}
	hits = append(hits, Hit{RuleID: "C-allow", Action: ActionSkip, Severity: "info"})
	if a, w := Decide(hits); a != ActionSkip || w.RuleID != "C-allow" {
		t.Fatalf("skip must win: %s %v", a, w)
	}
	hits = append(hits, Hit{RuleID: "C-block", Action: ActionBlock, Severity: "info"})
	if a, _ := Decide(hits); a != ActionSkip {
		t.Fatalf("skip > block: %s", a)
	}
	if a, _ := Decide([]Hit{{RuleID: "x", Action: ActionLog}}); a != ActionLog {
		t.Fatalf("an enforced log hit decides log, got %q", a)
	}
	if a, w := Decide([]Hit{{RuleID: "x", Action: ActionBlock, Simulated: true}}); a != "" || w != nil {
		t.Fatalf("nothing enforces: got %q", a)
	}
	if a, w := Decide(nil); a != "" || w != nil {
		t.Fatal("no hits")
	}
}

func TestEvaluateModesAndOverrides(t *testing.T) {
	files := map[string]string{
		"rules/FT-0001.yaml": ruleYAML("FT-0001", `request.path == "/.env"`, "misdirect", "enforce"),
		"rules/FT-0002.yaml": ruleYAML("FT-0002", `request.path.startsWith("/.")`, "tarpit", "log"),
		"rules/FT-0003.yaml": ruleYAML("FT-0003", `session.secret_path_hits_1m >= 3`, "misdirect", "enforce", "phase: session"),
	}
	s := newSet(t, Options{Managed: managed(files)})
	req := Request{Path: "/.env", IP: "203.0.113.9"}
	if got := ids(s.Evaluate(PhaseRequest, req, Session{}, Decoy{})); got != "FT-0001:misdirect,FT-0002:tarpit/sim" {
		t.Fatalf("request phase: %s", got)
	}
	if got := ids(s.Evaluate(PhaseSession, req, Session{SecretPathHits1m: 3}, Decoy{})); got != "FT-0003:misdirect" {
		t.Fatalf("session phase: %s", got)
	}
	if s.Version() != "2026.01.01.1" {
		t.Fatalf("version %q", s.Version())
	}

	// Global log mode: everything simulated, Decide finds nothing to do.
	logSet := newSet(t, Options{Managed: managed(files), Mode: ModeLog})
	hits := logSet.Evaluate(PhaseRequest, req, Session{}, Decoy{})
	if got := ids(hits); got != "FT-0001:misdirect/sim,FT-0002:tarpit/sim" {
		t.Fatalf("global log: %s", got)
	}
	if a, _ := Decide(hits); a != "" {
		t.Fatalf("global log mode must not act: %s", a)
	}

	// Config overrides, then database overrides on top (database wins field by field).
	block, enforce, logm, off := ActionBlock, ModeEnforce, ModeLog, false
	db, err := store.Open(":memory:")
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	cfg := map[string]Override{
		"FT-0001": {Action: &block},
		"FT-0002": {Mode: &enforce},
	}
	s = newSet(t, Options{Managed: managed(files), Config: cfg, DB: db})
	if got := ids(s.Evaluate(PhaseRequest, req, Session{}, Decoy{})); got != "FT-0001:block,FT-0002:tarpit" {
		t.Fatalf("config overrides: %s", got)
	}
	if err := s.SetOverride("FT-0001", Override{Mode: &logm}); err != nil {
		t.Fatal(err)
	}
	if err := s.SetOverride("FT-0002", Override{Enabled: &off}); err != nil {
		t.Fatal(err)
	}
	if got := ids(s.Evaluate(PhaseRequest, req, Session{}, Decoy{})); got != "FT-0001:block/sim" {
		t.Fatalf("db overrides (FT-0001 keeps the config action, takes the db mode; FT-0002 disabled): %s", got)
	}
	for _, ri := range s.Rules() {
		switch ri.ID {
		case "FT-0001":
			if ri.Action != ActionBlock || ri.Mode != ModeLog || !ri.Enabled || ri.DefaultAction != ActionMisdirect || ri.Override == nil {
				t.Fatalf("FT-0001 info: %+v", ri)
			}
		case "FT-0002":
			if ri.Enabled {
				t.Fatalf("FT-0002 should be disabled: %+v", ri)
			}
		}
	}
	// A new engine over the same database sees the stored overrides.
	s2 := newSet(t, Options{Managed: managed(files), Config: cfg, DB: db})
	if got := ids(s2.Evaluate(PhaseRequest, req, Session{}, Decoy{})); got != "FT-0001:block/sim" {
		t.Fatalf("persisted overrides: %s", got)
	}
	// PATCH semantics through WriteOverride: only the given field changes.
	o, err := WriteOverride(db, "FT-0001", Override{Action: &enforce})
	if err == nil {
		t.Fatalf("invalid action accepted: %+v", o)
	}
	o, err = WriteOverride(db, "FT-0001", Override{Mode: &enforce})
	if err != nil || o.Mode == nil || *o.Mode != ModeEnforce || o.Action != nil {
		t.Fatalf("WriteOverride: %+v %v", o, err)
	}
	if err := s2.ClearOverride("FT-0002"); err != nil {
		t.Fatal(err)
	}
	if got := ids(s2.Evaluate(PhaseRequest, req, Session{}, Decoy{})); got != "FT-0001:block,FT-0002:tarpit" {
		t.Fatalf("after WriteOverride + ClearOverride: %s", got)
	}
	if err := s2.SetOverride("FT-9999", Override{Mode: &enforce}); err == nil {
		t.Fatal("override for an unknown rule accepted")
	}
	if _, err := New(Options{Config: map[string]Override{"FT-0001": {Mode: &block}}}); err == nil {
		t.Fatal("invalid config override accepted")
	}
}

func TestSkipBypassesOtherRules(t *testing.T) {
	dir := t.TempDir()
	os.WriteFile(filepath.Join(dir, "allow.yaml"), []byte(ruleYAML("C-monitor", `ua_matches("^uptime-kuma/")`, "skip", "enforce")), 0o600)
	files := map[string]string{"rules/FT-0001.yaml": ruleYAML("FT-0001", `request.path == "/.env"`, "misdirect", "enforce")}
	s := newSet(t, Options{Managed: managed(files), CustomDir: dir})
	hits := s.Evaluate(PhaseRequest, Request{Path: "/.env", UA: "Uptime-Kuma/1.23"}, Session{}, Decoy{})
	if got := ids(hits); got != "C-monitor:skip" {
		t.Fatalf("skip should be the only hit: %s", got)
	}
	if a, _ := Decide(hits); a != ActionSkip {
		t.Fatalf("decide: %s", a)
	}
	if got := ids(s.Evaluate(PhaseRequest, Request{Path: "/.env", UA: "curl/8"}, Session{}, Decoy{})); got != "FT-0001:misdirect" {
		t.Fatalf("no skip: %s", got)
	}
	// A skip rule in log mode only reports what it would skip.
	logm := ModeLog
	s = newSet(t, Options{Managed: managed(files), CustomDir: dir, Config: map[string]Override{"C-monitor": {Mode: &logm}}})
	if got := ids(s.Evaluate(PhaseRequest, Request{Path: "/.env", UA: "Uptime-Kuma/1.23"}, Session{}, Decoy{})); got != "C-monitor:skip/sim,FT-0001:misdirect" {
		t.Fatalf("simulated skip: %s", got)
	}
}

func TestValidation(t *testing.T) {
	for name, tc := range map[string]struct{ src, yaml string }{
		"managed id":           {SourceManaged, ruleYAML("C-x", "true", "log", "log")},
		"custom id":            {SourceCustom, ruleYAML("FT-0001", "true", "log", "log")},
		"managed block":        {SourceManaged, ruleYAML("FT-0001", "true", "block", "log")},
		"bad action":           {SourceCustom, ruleYAML("C-x", "true", "drop", "log")},
		"bad mode":             {SourceCustom, ruleYAML("C-x", "true", "log", "simulate")},
		"unknown field":        {SourceCustom, ruleYAML("C-x", "true", "log", "log", "acton: block")},
		"bad evidence":         {SourceCustom, ruleYAML("C-x", "true", "log", "log", "evidence: [robot]")},
		"bad severity":         {SourceCustom, strings.Replace(ruleYAML("C-x", "true", "log", "log"), "severity: medium", "severity: urgent", 1)},
		"bad phase":            {SourceCustom, ruleYAML("C-x", "true", "log", "log", "phase: response")},
		"score out of range":   {SourceCustom, strings.Replace(ruleYAML("C-x", "true", "log", "log"), "score: 1.5", "score: 50", 1)},
		"reference not an URL": {SourceCustom, ruleYAML("C-x", "true", "log", "log", "references: [see wiki]")},
	} {
		if _, err := ParseRules([]byte(tc.yaml), "t.yaml", tc.src); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
	// Custom rules may block (the operator opted in); defaults fill in.
	rs, err := ParseRules([]byte("id: C-block-admin\nversion: 1\nname: x\nseverity: low\nexpression: request.path == '/admin'\naction: block\n"), "t.yaml", SourceCustom)
	if err != nil || len(rs) != 1 || rs[0].Mode != ModeLog || rs[0].Phase != PhaseRequest {
		t.Fatalf("custom block rule: %v %+v", err, rs)
	}
	for name, expr := range map[string]string{
		"type error":         `session.requests > "3"`,
		"not bool":           `request.path`,
		"unknown field":      `request.cookie == "x"`,
		"ua_matches var":     `ua_matches(request.path)`,
		"ua_matches regex":   `ua_matches("(")`,
		"path_in not a list": `path_in(request.path)`,
		"path_in variables":  `path_in([request.host])`,
		"syntax":             `request.path ==`,
	} {
		if _, err := Compile(expr); err == nil {
			t.Errorf("%s: %q compiled", name, expr)
		}
	}
}

func TestHelpersAndFields(t *testing.T) {
	r := Request{Method: "POST", Path: "/App/.ENV.production", Query: "a=1", Host: "shop.example", IP: "198.51.100.7",
		UA: "Python-HTTPX/0.27", ContentType: "application/json", Proto: "HTTP/1.1", BodySize: 42,
		Headers: map[string]string{"x-client-model": "gpt-5"}}
	s := Session{ID: "s1", Requests: 9, Requests1m: 8, DistinctPaths: 7, NotFound1m: 6, SecretPathHits1m: 5, DecoyHits: 4,
		MedianGapMs: 1500.5, AgeS: 120, Label: "ai_agent", Confidence: 0.8, SelfReported: true, HasCookie: true}
	d := Decoy{Hit: true, Kind: "mcp"}
	for expr, want := range map[string]bool{
		`ua_matches("python-httpx")`:                                              true, // case-insensitive
		`ua_matches("^curl")`:                                                     false,
		`path_in(["*/.env.*"])`:                                                   true,
		`path_in(["/app/*"])`:                                                     true,
		`path_in(["*production"])`:                                                true,
		`path_in(["/.env"])`:                                                      false,
		`request.method == "POST" && request.query == "a=1"`:                      true,
		`request.host == "shop.example" && request.ip == "198.51.100.7"`:          true,
		`request.content_type.startsWith("application/json")`:                     true,
		`request.proto == "HTTP/1.1" && request.body_size == 42`:                  true,
		`request.headers["x-client-model"] == "gpt-5"`:                            true,
		`"x-operator" in request.headers`:                                         false,
		`session.id == "s1" && session.requests == 9 && session.requests_1m == 8`: true,
		`session.distinct_paths == 7 && session.not_found_1m == 6 && session.secret_path_hits_1m == 5`: true,
		`session.decoy_hits == 4 && session.median_gap_ms > 1500 && session.age_s == 120`:              true,
		`session.label == "ai_agent" && session.confidence >= 0.8`:                                     true,
		`session.self_reported && session.has_cookie`:                                                  true,
		`decoy.hit && decoy.kind == "mcp"`:                                                             true,
		`request.path.lowerAscii().contains("/.env")`:                                                  true,
	} {
		rule := &Rule{ID: "C-t", Expression: expr, Tests: []Example{{Name: expr, Match: want, Request: r, Session: s, Decoy: d}}}
		res, err := RunExamples(rule)
		if err != nil {
			t.Errorf("%s: %v", expr, err)
			continue
		}
		if !res[0].OK() {
			t.Errorf("%s: want %v got %v %s", expr, want, res[0].Got, res[0].Err)
		}
	}
	if len(FieldNames()) != 25 {
		t.Errorf("fields: %d", len(FieldNames()))
	}
}

func TestFailOpenOnCostAndErrors(t *testing.T) {
	files := map[string]string{
		// Quadratic work over the headers: blows the cost limit with enough headers.
		"rules/FT-0001.yaml": ruleYAML("FT-0001",
			`request.headers.all(a, request.headers.all(b, request.headers[a].matches("^(a|b|c)*$") || request.headers[b].size() >= 0))`, "block", "enforce"),
		// A missing map key is a runtime error.
		"rules/FT-0002.yaml": ruleYAML("FT-0002", `request.headers["x-missing"] == "1"`, "tarpit", "enforce"),
		"rules/FT-0003.yaml": ruleYAML("FT-0003", `request.path == "/"`, "misdirect", "enforce"),
	}
	for i := range files {
		files[i] = strings.Replace(files[i], "action: block", "action: tarpit", 1)
	}
	s := newSet(t, Options{Managed: managed(files)})
	h := map[string]string{}
	for i := 0; i < 300; i++ {
		h[fmt.Sprintf("x-h%d", i)] = strings.Repeat("ab", 40) + "z"
	}
	start := time.Now()
	hits := s.Evaluate(PhaseRequest, Request{Path: "/", Headers: h}, Session{}, Decoy{})
	if got := ids(hits); got != "FT-0003:misdirect" {
		t.Fatalf("failing rules must not match: %s", got)
	}
	if d := time.Since(start); d > 2*time.Second {
		t.Fatalf("cost limit did not stop the rule: %s", d)
	}
	errs := map[string]int64{}
	for _, ri := range s.Rules() {
		errs[ri.ID] = ri.Errors
	}
	if errs["FT-0001"] != 1 || errs["FT-0002"] != 1 || errs["FT-0003"] != 0 {
		t.Fatalf("error counts: %v", errs)
	}
}

func TestLoadingErrorsAndReload(t *testing.T) {
	dir := t.TempDir()
	write := func(name, body string) {
		if err := os.WriteFile(filepath.Join(dir, name), []byte(body), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	write("good.yaml", ruleYAML("C-good", `request.path == "/x"`, "log", "enforce")+"---\n"+ruleYAML("C-two", `request.path == "/y"`, "log", "enforce"))
	write("bad.yaml", ruleYAML("C-bad", `request.path ==`, "log", "enforce"))
	write("dup.yml", ruleYAML("FT-0001", `true`, "log", "enforce"))
	write("notes.txt", "ignored")
	fail := false
	files := map[string]string{"rules/FT-0001.yaml": ruleYAML("FT-0001", `request.path == "/.env"`, "misdirect", "enforce"),
		"rules/FT-0002.yaml": ruleYAML("FT-0002", `request.path ==`, "misdirect", "enforce")}
	src := managed(files)
	m := func() (ManagedSet, error) {
		if fail {
			return ManagedSet{}, fmt.Errorf("feed unavailable")
		}
		return src()
	}
	s, err := New(Options{Managed: m, CustomDir: dir})
	if s == nil || err == nil {
		t.Fatalf("want an engine and an error listing skipped rules: %v", err)
	}
	var got []string
	for _, r := range s.Rules() {
		got = append(got, r.ID+"/"+r.Source)
	}
	if strings.Join(got, ",") != "C-good/custom,C-two/custom,FT-0001/managed" {
		t.Fatalf("loaded: %v", got)
	}
	if n := len(s.Errors()); n != 3 { // FT-0002 compile, C-bad compile, dup.yml id (custom may not use FT-)
		t.Fatalf("errors: %q", s.Errors())
	}
	// The feed failing on a later reload keeps the managed rules we had.
	fail = true
	_ = s.Reload()
	if s.Rule("FT-0001") == nil || s.Version() != "2026.01.01.1" {
		t.Fatal("managed rules lost when the feed failed")
	}
	if s.Rule("C-good").File != filepath.Join(dir, "good.yaml") {
		t.Fatalf("file: %s", s.Rule("C-good").File)
	}
	// A duplicate ID: the first one loaded wins, the other is reported.
	write("dup.yml", ruleYAML("C-good", `true`, "log", "enforce"))
	fail = false
	_ = s.Reload()
	found := false
	for _, e := range s.Errors() {
		found = found || strings.Contains(e, "duplicate rule id C-good")
	}
	if !found {
		t.Fatalf("duplicate not reported: %q", s.Errors())
	}
}

func TestWatchReloadsOnChange(t *testing.T) {
	dir := t.TempDir()
	fp := "a"
	s := newSet(t, Options{CustomDir: dir, Fingerprint: func() string { return fp }})
	if len(s.Rules()) != 0 {
		t.Fatal("expected no rules")
	}
	before := s.fingerprint()
	os.WriteFile(filepath.Join(dir, "r.yaml"), []byte(ruleYAML("C-new", "true", "log", "log")), 0o600)
	if s.fingerprint() == before {
		t.Fatal("fingerprint did not change with the custom dir")
	}
	fp = "b"
	if s.fingerprint() == before {
		t.Fatal("fingerprint did not change with the feed")
	}
}

func TestSecretPaths(t *testing.T) {
	for p, want := range map[string]bool{
		"/.env": true, "/api/.env.production": true, "/.git/config": true, "/.AWS/credentials": true, "/x/.mcp.json": true,
		"/wp-config.php?x=1": true, "/environment": false, "/": false, "/.github/workflows/ci.yml": false, "/docs/env": false,
	} {
		if IsSecretPath(p) != want {
			t.Errorf("IsSecretPath(%q) != %v", p, want)
		}
	}
}
