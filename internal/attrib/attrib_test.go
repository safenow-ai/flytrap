package attrib

import (
	"net/http"
	"strings"
	"testing"
	"unicode/utf8"
)

func TestClean(t *testing.T) {
	for in, want := range map[string]string{
		"claude-code/2.1":           "claude-code/2.1",
		"  a\r\n\tb  ":              "a b",
		"\x1b[31mred\x1b[0m":        "[31mred[0m",
		"evil\u202eexe.txt\u200b":   "evilexe.txt",
		"bad\xffutf8":               "badutf8",
		"<script>alert(1)</script>": "<script>alert(1)</script>", // escaping is the renderer's job
		"@everyone `x`":             "@everyone `x`",
		"\x00\x07":                  "",
	} {
		if got := Clean(in); got != want {
			t.Errorf("Clean(%q) = %q, want %q", in, got, want)
		}
	}
	long := Clean(strings.Repeat("é ", 1000))
	if n := utf8.RuneCountInString(long); n > MaxLen || n < MaxLen-2 {
		t.Errorf("cap: %d runes", n)
	}
}

func TestSources(t *testing.T) {
	h := http.Header{}
	h.Set("X-Client-Name", "openhands/0.9")
	h.Set("X-Client-Model", "gpt-5")
	h.Set("X-Purpose", "  INC-1 ")
	got := FromHeaders(h)
	if got["client"] != "openhands/0.9" || got["model"] != "gpt-5" || got["task"] != "INC-1" || len(got) != 3 {
		t.Errorf("headers = %v", got)
	}
	if FromHeaders(http.Header{}) != nil {
		t.Error("no headers should be nil")
	}
	b := FromBody([]byte(`{"requester":{"client":"x","model":"m","operator":"o","purpose":"p","extra":"ignored","task":7}}`))
	if b["client"] != "x" || b["model"] != "m" || b["operator"] != "o" || b["task"] != "p" || len(b) != 4 {
		t.Errorf("body = %v", b)
	}
	if FromBody([]byte(`not json`)) != nil || FromBody([]byte(`{"requester":"x"}`)) != nil {
		t.Error("bad bodies should be nil")
	}
	m := FromMap(map[string]any{"agent": "a", "model": "m", "operator": "o", "task": "t"})
	if m["client"] != "a" || m["task"] != "t" {
		t.Errorf("mcp requester = %v", m)
	}
	back := FromDetail(map[string]any{"self_report": map[string]any{"client": "a", "bogus": "x", "model": 3}})
	if back["client"] != "a" || len(back) != 1 {
		t.Errorf("from detail = %v", back)
	}
	dst, changed := Merge(nil, map[string]string{"client": "a", "model": ""})
	if !changed || dst["client"] != "a" || len(dst) != 1 {
		t.Errorf("merge = %v %v", dst, changed)
	}
	dst, changed = Merge(dst, map[string]string{"client": "a", "operator": "o"})
	if !changed || dst["operator"] != "o" {
		t.Errorf("merge = %v %v", dst, changed)
	}
	if _, changed = Merge(dst, map[string]string{"client": "a"}); changed {
		t.Error("same value reported as a change")
	}
}
