// Package token generates per-install token formats and finds tokens inside requests.
package token

import (
	"crypto/rand"
	"encoding/base64"
	"encoding/hex"
	"math/big"
	"net/http"
	"net/url"
	"regexp"
	"strings"
)

const b62 = "0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz"

// Styles are the shapes a token can take. Each install picks one at random, so no two installs share
// a recognisable format.
var Styles = []string{"hex", "b62", "uuid"}

// MinLen is the shortest string treated as a token candidate.
const MinLen = 12

// Random returns n random characters from alphabet.
func Random(alphabet string, n int) string {
	out := make([]byte, n)
	max := big.NewInt(int64(len(alphabet)))
	for i := range out {
		v, err := rand.Int(rand.Reader, max)
		if err != nil {
			panic(err)
		}
		out[i] = alphabet[v.Int64()]
	}
	return string(out)
}

// New returns a fresh token in the given style.
func New(style string) string {
	switch style {
	case "b62":
		return Random(b62, 22)
	case "uuid":
		b := make([]byte, 16)
		_, _ = rand.Read(b)
		b[6] = (b[6] & 0x0f) | 0x40
		b[8] = (b[8] & 0x3f) | 0x80
		h := hex.EncodeToString(b)
		return h[0:8] + "-" + h[8:12] + "-" + h[12:16] + "-" + h[16:20] + "-" + h[20:]
	default:
		return Random("0123456789abcdef", 24)
	}
}

// Secret returns a high-entropy secret (passwords, API keys).
func Secret(n int) string { return Random(b62, n) }

// PickStyle chooses a random style for a new install.
func PickStyle() string { return Styles[int(Random("012", 1)[0]-'0')] }

// AWSAccessKeyID returns a format-valid but random access key ID (used only for previews).
func AWSAccessKeyID() string { return "AKIA" + Random("ABCDEFGHIJKLMNOPQRSTUVWXYZ234567", 16) }

var uuidRe = regexp.MustCompile(`[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}`)

// Candidates splits text into strings that could be tokens: runs of [A-Za-z0-9_-] of at least
// MinLen, plus whole UUIDs and sub-runs split on '_' and '-' (so "svc_live_<token>" still matches
// a token registered without its prefix).
func Candidates(text string) []string {
	seen := map[string]bool{}
	var out []string
	add := func(s string) {
		if len(s) >= MinLen && !seen[s] {
			seen[s] = true
			out = append(out, s)
		}
	}
	for _, u := range uuidRe.FindAllString(text, -1) {
		add(u)
	}
	isTok := func(r rune) bool {
		return r == '_' || r == '-' || (r >= '0' && r <= '9') || (r >= 'a' && r <= 'z') || (r >= 'A' && r <= 'Z')
	}
	for _, f := range strings.FieldsFunc(text, func(r rune) bool { return !isTok(r) }) {
		add(f)
		for _, sub := range strings.FieldsFunc(f, func(r rune) bool { return r == '_' || r == '-' }) {
			add(sub)
		}
		// "<prefix>_<token>" where the token itself contains '-' or '_' (uuid, b62 is safe)
		if i := strings.IndexAny(f, "_"); i > 0 {
			add(f[i+1:])
		}
	}
	return out
}

// FromRequest collects token candidates from the path, query, auth headers, cookies and body.
func FromRequest(r *http.Request, body []byte) []string {
	var parts []string
	parts = append(parts, r.URL.Path)
	if p, err := url.PathUnescape(r.URL.RawPath); err == nil && p != "" {
		parts = append(parts, p)
	}
	parts = append(parts, r.URL.RawQuery)
	if q, err := url.QueryUnescape(r.URL.RawQuery); err == nil {
		parts = append(parts, q)
	}
	for _, h := range []string{"Authorization", "X-Api-Key", "X-Auth-Token", "X-Vault-Token", "Private-Token", "Cookie"} {
		v := r.Header.Get(h)
		if v == "" {
			continue
		}
		parts = append(parts, v)
		if strings.HasPrefix(strings.ToLower(v), "basic ") {
			if dec, err := base64.StdEncoding.DecodeString(strings.TrimSpace(v[6:])); err == nil {
				parts = append(parts, string(dec))
			}
		}
	}
	if u, p, ok := r.BasicAuth(); ok {
		parts = append(parts, u, p)
	}
	if len(body) > 0 {
		parts = append(parts, string(body))
		if q, err := url.QueryUnescape(string(body)); err == nil {
			parts = append(parts, q)
		}
	}
	return Candidates(strings.Join(parts, " "))
}
