package gateway

import (
	"container/list"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/safenow-ai/flytrap/internal/rules"
)

// CookieName is the session cookie the gateway sets on responses it serves itself.
const CookieName = "__ft"

// perSecond counts events in the last 60 seconds (one slot per second).
type perSecond struct {
	sec [60]int64
	n   [60]int32
}

func (p *perSecond) add(now int64) {
	i := now % 60
	if p.sec[i] != now {
		p.sec[i], p.n[i] = now, 0
	}
	p.n[i]++
}

func (p *perSecond) sum(now int64) int {
	t := 0
	for i := range p.sec {
		if now-p.sec[i] < 60 && p.sec[i] <= now {
			t += int(p.n[i])
		}
	}
	return t
}

const (
	maxDistinctPaths = 4096
	gapSamples       = 32
)

// session is what the gateway knows about one client.
type session struct {
	mu        sync.Mutex
	id        string
	keys      []string
	elem      *list.Element
	hasCookie bool
	ip, ua    string
	first     time.Time
	created   time.Time // for idle expiry before the first request is recorded
	last      time.Time
	requests  int
	reqs, nf  perSecond
	secret    perSecond
	paths     map[uint64]struct{}
	distinct  int
	gaps      [gapSamples]float64
	ngaps     int
	decoyHits int
	ruleHits  int

	label        string
	confidence   float64
	selfReported bool

	flag      string // action from a session-phase rule
	flagRule  string
	flagUntil time.Time
}

// touch records one request.
func (s *session) touch(path string, now time.Time) {
	sec := now.Unix()
	if !s.last.IsZero() {
		g := float64(now.Sub(s.last).Microseconds()) / 1000
		s.gaps[s.ngaps%gapSamples] = g
		s.ngaps++
	}
	s.last = now
	s.requests++
	s.reqs.add(sec)
	if s.distinct < maxDistinctPaths {
		k := fnv64a(path)
		if _, ok := s.paths[k]; !ok {
			s.paths[k] = struct{}{}
			s.distinct++
		}
	}
	if isSecretPath(path) {
		s.secret.add(sec)
	}
}

func fnv64a(s string) uint64 {
	h := uint64(14695981039346656037)
	for i := 0; i < len(s); i++ {
		h ^= uint64(s[i])
		h *= 1099511628211
	}
	return h
}

func (s *session) medianGap() float64 {
	n := s.ngaps
	if n > gapSamples {
		n = gapSamples
	}
	if n == 0 {
		return 0
	}
	var buf [gapSamples]float64
	g := buf[:n]
	copy(g, s.gaps[:n])
	sort.Float64s(g)
	if n%2 == 1 {
		return g[n/2]
	}
	return (g[n/2-1] + g[n/2]) / 2
}

// snapshot is the session as the rules engine sees it. Call with s.mu held.
func (s *session) snapshot(now time.Time) rules.Session {
	sec := now.Unix()
	return rules.Session{ID: s.id, Requests: s.requests, Requests1m: s.reqs.sum(sec), DistinctPaths: s.distinct, NotFound1m: s.nf.sum(sec),
		SecretPathHits1m: s.secret.sum(sec), DecoyHits: s.decoyHits, MedianGapMs: s.medianGap(), AgeS: int(now.Sub(s.first).Seconds()),
		Label: s.label, Confidence: s.confidence, SelfReported: s.selfReported, HasCookie: s.hasCookie}
}

// detail is the session snapshot recorded with an event (docs/api.md, "Session snapshot").
func (s *session) detail(now time.Time) map[string]any {
	sn := s.snapshot(now)
	action := ""
	if now.Before(s.flagUntil) {
		action = s.flag
	}
	return map[string]any{"id": sn.ID, "requests": sn.Requests, "requests_1m": sn.Requests1m, "distinct_paths": sn.DistinctPaths,
		"not_found_1m": sn.NotFound1m, "secret_path_hits_1m": sn.SecretPathHits1m, "decoy_hits": sn.DecoyHits, "rule_hits": s.ruleHits,
		"median_gap_ms": sn.MedianGapMs, "age_s": sn.AgeS, "has_cookie": sn.HasCookie, "self_reported": sn.SelfReported, "action": action}
}

// tracker is an LRU of sessions with an idle TTL.
type tracker struct {
	mu  sync.Mutex
	m   map[string]*session
	ll  *list.List
	max int
	ttl time.Duration
}

func newTracker(max int, ttl time.Duration) *tracker {
	if max <= 0 {
		max = 100000
	}
	if ttl <= 0 {
		ttl = 30 * time.Minute
	}
	return &tracker{m: map[string]*session{}, ll: list.New(), max: max, ttl: ttl}
}

// get returns the session for key, creating it. The caller locks s.mu to read or change it.
func (s *session) idle(now time.Time, ttl time.Duration) bool {
	last := s.last
	if last.IsZero() {
		last = s.created
	}
	return now.Sub(last) > ttl
}

func (t *tracker) get(key string, hasCookie bool, ip, ua string, now time.Time) *session {
	t.mu.Lock()
	defer t.mu.Unlock()
	if s, ok := t.m[key]; ok {
		s.mu.Lock()
		expired := s.idle(now, t.ttl)
		s.mu.Unlock()
		if !expired {
			t.ll.MoveToFront(s.elem)
			return s
		}
		t.remove(s)
	}
	s := &session{id: key, keys: []string{key}, hasCookie: hasCookie, ip: ip, ua: ua, first: now, created: now, paths: map[uint64]struct{}{}}
	s.elem = t.ll.PushFront(s)
	t.m[key] = s
	for t.ll.Len() > t.max {
		t.remove(t.ll.Back().Value.(*session))
	}
	// Drop a few idle sessions from the tail on every insert, so memory follows real traffic.
	for i := 0; i < 4; i++ {
		b := t.ll.Back()
		if b == nil {
			break
		}
		old := b.Value.(*session)
		if old == s {
			break
		}
		old.mu.Lock()
		idle := old.idle(now, t.ttl)
		old.mu.Unlock()
		if !idle {
			break
		}
		t.remove(old)
	}
	return s
}

// lookup returns a live session by key, or nil.
func (t *tracker) lookup(key string) *session {
	t.mu.Lock()
	defer t.mu.Unlock()
	return t.m[key]
}

// alias makes key point at s too (a cookie handed to a hash-keyed session).
func (t *tracker) alias(key string, s *session) {
	t.mu.Lock()
	defer t.mu.Unlock()
	if _, ok := t.m[key]; ok {
		return
	}
	t.m[key] = s
	s.keys = append(s.keys, key)
}

func (t *tracker) remove(s *session) {
	for _, k := range s.keys {
		if t.m[k] == s {
			delete(t.m, k)
		}
	}
	t.ll.Remove(s.elem)
}

func (t *tracker) len() int {
	t.mu.Lock()
	defer t.mu.Unlock()
	return t.ll.Len()
}

// sessionKey is "c_<cookie>" for a valid __ft cookie, else "h_<hash of IP, UA, Accept-Language>".
func sessionKey(cookie, ip, ua, lang string) (key string, hasCookie bool) {
	if validCookie(cookie) {
		return "c_" + cookie, true
	}
	h := sha256.Sum256([]byte(ip + "\x00" + ua + "\x00" + lang))
	return "h_" + hex.EncodeToString(h[:12]), false
}

func validCookie(c string) bool {
	if len(c) < 16 || len(c) > 64 {
		return false
	}
	for _, r := range c {
		if !(r >= 'a' && r <= 'z' || r >= 'A' && r <= 'Z' || r >= '0' && r <= '9' || r == '-' || r == '_') {
			return false
		}
	}
	return true
}

func newCookieValue() string {
	b := make([]byte, 16)
	_, _ = rand.Read(b)
	return base64.RawURLEncoding.EncodeToString(b)
}

// secretPaths are well-known secret files and dumps; asking for several is a sweep.
var (
	secretExact  = map[string]bool{"/.env": true, "/.git/config": true, "/.git/head": true, "/.aws/credentials": true, "/.ssh/id_rsa": true, "/id_rsa": true, "/.npmrc": true, "/.pypirc": true, "/.netrc": true, "/.htpasswd": true, "/.docker/config.json": true, "/.kube/config": true, "/config.json": true, "/secrets.json": true, "/credentials.json": true, "/actuator/env": true, "/server-status": true, "/phpinfo.php": true, "/.well-known/mcp.json": true, "/.mcp.json": true, "/.vscode/sftp.json": true, "/web.config": true, "/.ds_store": true, "/wp-config.php": true}
	secretPrefix = []string{"/.env.", "/.git/", "/backup", "/backups/", "/dump", "/wp-config.php.", "/config/secrets", "/.aws/", "/.ssh/", "/api/internal/"}
	secretSuffix = []string{".sql", ".sql.gz", ".dump", ".bak", ".pem", ".key", ".tfstate", ".kdbx", ".sqlite"}
)

func isSecretPath(p string) bool {
	if len(p) < 2 {
		return false
	}
	l := strings.ToLower(p)
	if secretExact[l] {
		return true
	}
	for _, x := range secretPrefix {
		if strings.HasPrefix(l, x) {
			return true
		}
	}
	for _, x := range secretSuffix {
		if strings.HasSuffix(l, x) {
			return true
		}
	}
	return false
}
