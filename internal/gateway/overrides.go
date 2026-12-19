package gateway

import (
	"sync"

	"github.com/safenow-ai/flytrap/internal/client"
	"github.com/safenow-ai/flytrap/internal/rules"
)

// RemoteOverrides lets a standalone gateway's rules engine use the trap server's rule overrides
// (config and console), so a rule switched to enforce in the console acts on every gateway. When the
// server can't be reached it keeps the last overrides it got, so rules don't flap back to their
// defaults during an outage.
type RemoteOverrides struct {
	C    *client.Client
	Logf func(format string, args ...any)

	mu   sync.Mutex
	last map[string]rules.Override
}

// RuleOverrides implements rules.OverrideStore.
func (r *RemoteOverrides) RuleOverrides() (map[string]rules.Override, error) {
	m, err := r.C.RuleOverrides()
	r.mu.Lock()
	defer r.mu.Unlock()
	if err != nil {
		if r.Logf != nil {
			r.Logf("gateway: rule overrides from the trap server: %v (keeping the last ones)", err)
		}
		if r.last == nil {
			return map[string]rules.Override{}, nil
		}
		return r.last, nil
	}
	r.last = m
	return m, nil
}

// SetRuleOverride implements rules.OverrideStore (the console on the trap server is the usual way).
func (r *RemoteOverrides) SetRuleOverride(id string, o rules.Override) error {
	return r.C.SetRuleOverride(id, o)
}

var _ rules.OverrideStore = (*RemoteOverrides)(nil)
