package gateway

import (
	"net/http"
	"sync"

	"github.com/safenow-ai/flytrap/internal/client"
	"github.com/safenow-ai/flytrap/internal/rules"
)

// RemoteRules gives a standalone gateway the trap server's custom rules (its custom rules directory
// and rules from a management server) and global mode, from GET /api/v1/rules/custom. The gateway's
// own custom rules win on an ID clash. When the server can't be reached the last rules stay; a
// server older than 0.4 (404) leaves the gateway with its own rules, as before.
type RemoteRules struct {
	C    *client.Client
	Logf func(format string, args ...any) // rate-limited by the caller
	// Log gets messages that are written once (not rate-limited); default Logf.
	Log func(format string, args ...any)

	mu      sync.Mutex
	old     bool // the server answered 404
	clashes map[string]bool
}

func (r *RemoteRules) logOnce(format string, args ...any) {
	if r.Log != nil {
		r.Log(format, args...)
	} else if r.Logf != nil {
		r.Logf(format, args...)
	}
}

// Layer fetches the server's custom rules. ok is false when they could not be fetched (keep the
// current layer).
func (r *RemoteRules) Layer() (rules.Layer, bool) {
	cr, err := r.C.CustomRules()
	r.mu.Lock()
	defer r.mu.Unlock()
	if client.IsStatus(err, http.StatusNotFound) {
		if !r.old {
			r.old = true
			r.logOnce("gateway: the trap server does not serve /api/v1/rules/custom (older than 0.4): using this gateway's own custom rules only")
		}
		return rules.Layer{}, true
	}
	if err != nil {
		if r.Logf != nil {
			r.Logf("gateway: custom rules from the trap server: %v (keeping the last ones)", err)
		}
		return rules.Layer{}, false
	}
	r.old = false
	l := rules.Layer{Mode: cr.GlobalMode}
	for _, it := range cr.Items {
		l.Rules = append(l.Rules, rules.LayerRule{ID: it.ID, YAML: it.YAML, Origin: it.Origin})
	}
	return l, true
}

// Refresh fetches the server's rules and reloads eng (keeping the last rules when the server is
// unreachable), then logs each ID clash with the gateway's own custom rules once.
func (r *RemoteRules) Refresh(eng *rules.Set) {
	if l, ok := r.Layer(); ok {
		_ = eng.SetLayer(l)
	} else {
		_ = eng.Reload()
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.clashes == nil {
		r.clashes = map[string]bool{}
	}
	for _, le := range eng.LoadErrors() {
		if le.Error != rules.ErrLocalWins || r.clashes[le.ID] {
			continue
		}
		r.clashes[le.ID] = true
		r.logOnce("gateway: custom rule %s from the trap server is not used: this gateway's own custom rule with the same id wins", le.ID)
	}
}
