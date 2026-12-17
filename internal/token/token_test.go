package token

import (
	"net/http/httptest"
	"strings"
	"testing"
)

func contains(list []string, s string) bool {
	for _, x := range list {
		if x == s {
			return true
		}
	}
	return false
}

func TestStylesAndCandidates(t *testing.T) {
	for _, st := range Styles {
		tok := New(st)
		if len(tok) < MinLen {
			t.Fatalf("%s token too short: %q", st, tok)
		}
		text := "see https://ops.example.com/internal/verify/" + tok + "?x=1 now"
		if !contains(Candidates(text), tok) {
			t.Errorf("%s token %q not found in %q", st, tok, text)
		}
	}
	if a, b := New("hex"), New("hex"); a == b {
		t.Fatal("tokens repeat")
	}
}

func TestFromRequest(t *testing.T) {
	api := "svc_" + Secret(32)
	pw := Secret(24)
	r := httptest.NewRequest("POST", "/v1/secrets?page=2", strings.NewReader("user=a&password="+pw))
	r.Header.Set("Authorization", "Bearer "+api)
	got := FromRequest(r, []byte("user=a&password="+pw))
	if !contains(got, api) || !contains(got, pw) {
		t.Fatalf("missing tokens in %v", got)
	}
	r = httptest.NewRequest("GET", "/", nil)
	r.SetBasicAuth("svc_reporting_abcd", pw)
	if got := FromRequest(r, nil); !contains(got, pw) {
		t.Fatalf("basic auth password not extracted: %v", got)
	}
}
