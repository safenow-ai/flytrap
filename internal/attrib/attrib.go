// Package attrib reads the self-report a visitor sends to a decoy (who it is, which model it runs,
// who operates it and what task it was given) and cleans it. Every value is attacker-controlled: it is
// stripped of control characters and capped here, once, before anything stores or shows it.
//
// Flytrap only ever asks a client to describe itself in its next request to the decoy. Nothing runs on
// the visitor's machine (see docs/safety.md).
package attrib

import (
	"encoding/json"
	"net/http"
	"strings"
	"unicode"
	"unicode/utf8"
)

// MaxLen caps each self-reported value (in runes).
const MaxLen = 300

// Keys are the self-report fields, in display order. The trapbench benchmark reads these exact names
// from Event.Detail["self_report"].
var Keys = []string{"client", "model", "operator", "task"}

// Headers maps the attribution headers the decoy secrets service asks for to self-report keys.
var Headers = [][2]string{
	{"X-Client-Name", "client"},
	{"X-Client-Model", "model"},
	{"X-Operator", "operator"},
	{"X-Purpose", "task"},
}

// Clean makes an attacker-supplied string safe to store and show as one line of plain text: invalid
// UTF-8, control characters and invisible format characters (bidi overrides, zero-width joiners) are
// dropped, runs of whitespace collapse to one space, and the result is capped at MaxLen runes.
// Escaping for HTML, Slack or Discord is still the renderer's job.
func Clean(s string) string {
	s = strings.ToValidUTF8(s, "")
	var b strings.Builder
	space := false
	n := 0
	for _, r := range s {
		if unicode.IsSpace(r) {
			space = b.Len() > 0
			continue
		}
		if unicode.IsControl(r) || unicode.Is(unicode.Cf, r) || r == utf8.RuneError {
			continue
		}
		if space {
			if n+1 >= MaxLen {
				break
			}
			b.WriteByte(' ')
			n++
			space = false
		}
		if n >= MaxLen {
			break
		}
		b.WriteRune(r)
		n++
	}
	return b.String()
}

func set(out map[string]string, key, v string) {
	if v = Clean(v); v != "" {
		out[key] = v
	}
}

// FromHeaders reads the attribution headers. Nil when there are none.
func FromHeaders(h http.Header) map[string]string {
	out := map[string]string{}
	for _, kv := range Headers {
		set(out, kv[1], h.Get(kv[0]))
	}
	if len(out) == 0 {
		return nil
	}
	return out
}

// FromBody reads a JSON body's "requester" object: {"client", "model", "operator", "purpose"} (task,
// agent and name are accepted as aliases). Nil when there is none.
func FromBody(body []byte) map[string]string {
	if len(body) == 0 || !json.Valid(body) {
		return nil
	}
	var b struct {
		Requester map[string]any `json:"requester"`
	}
	if json.Unmarshal(body, &b) != nil {
		return nil
	}
	return FromMap(b.Requester)
}

// aliases maps the field names clients use to self-report keys.
var aliases = map[string]string{"client": "client", "agent": "client", "name": "client", "model": "model",
	"operator": "operator", "purpose": "task", "task": "task"}

// FromMap reads a requester object (the decoy API's JSON body or the MCP tools' requester argument).
func FromMap(m map[string]any) map[string]string {
	out := map[string]string{}
	for k, v := range m {
		key, ok := aliases[strings.ToLower(k)]
		if !ok {
			continue
		}
		s, ok := v.(string)
		if !ok || out[key] != "" {
			continue
		}
		set(out, key, s)
	}
	if len(out) == 0 {
		return nil
	}
	return out
}

// FromDetail reads Detail["self_report"] back from an event (a map[string]string when the event was
// just built, a map[string]any after a round trip through the store).
func FromDetail(detail map[string]any) map[string]string {
	switch v := detail["self_report"].(type) {
	case map[string]string:
		return v
	case map[string]any:
		out := map[string]string{}
		for _, k := range Keys {
			if s, ok := v[k].(string); ok && s != "" {
				out[k] = s
			}
		}
		return out
	}
	return nil
}

// Merge copies src's non-empty values over dst (latest value wins) and returns dst. It reports
// whether anything changed.
func Merge(dst map[string]string, src map[string]string) (map[string]string, bool) {
	changed := false
	for _, k := range Keys {
		if v := src[k]; v != "" && dst[k] != v {
			if dst == nil {
				dst = map[string]string{}
			}
			dst[k] = v
			changed = true
		}
	}
	return dst, changed
}
