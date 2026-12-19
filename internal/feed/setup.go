package feed

import (
	"crypto/ed25519"
	"fmt"
	"path/filepath"
	"time"

	"github.com/safenow-ai/flytrap/internal/config"
	"github.com/safenow-ai/flytrap/internal/rules"
	"github.com/safenow-ai/flytrap/internal/version"
	rulesbundle "github.com/safenow-ai/flytrap/rules"
)

// BuiltinKeys are the public keys of the official feed (base64 ed25519). The private key exists
// only as the FEED_SIGNING_KEY secret of the feed repository's release workflow. To rotate, add the
// new key here, release flytrap, then switch the workflow's secret; remove the old key a release
// later.
var BuiltinKeys = []string{
	"6edJFLR8NDCFcPDzk1e+Zz1SbZuLT8isIIKkjHRx6WE=", // flytrap-rules feed key 1
}

// TrustedKeys returns the built-in keys plus extra ones (rules.feed.public_keys).
func TrustedKeys(extra []string) ([]ed25519.PublicKey, error) {
	var out []ed25519.PublicKey
	for _, s := range append(append([]string(nil), BuiltinKeys...), extra...) {
		k, err := ParsePublicKey(s)
		if err != nil {
			return nil, fmt.Errorf("rules.feed.public_keys: %w", err)
		}
		out = append(out, k)
	}
	return out, nil
}

// RulesDir is $FLYTRAP_HOME/rules.
func RulesDir(cfg *config.Config) string { return filepath.Join(cfg.Home, "rules") }

// CustomDir is rules.custom_dir, default $FLYTRAP_HOME/rules/custom.
func CustomDir(cfg *config.Config) string {
	if cfg.Rules.CustomDir != "" {
		return cfg.Rules.CustomDir
	}
	return filepath.Join(RulesDir(cfg), "custom")
}

// FromConfig builds the feed manager for this install, with the embedded bundle as the baseline.
func FromConfig(cfg *config.Config) (*Manager, error) {
	keys, err := TrustedKeys(cfg.Rules.Feed.PublicKeys)
	if err != nil {
		return nil, err
	}
	iv := cfg.Rules.Feed.Interval.Duration
	if iv <= 0 {
		iv = 24 * time.Hour
	}
	return &Manager{Dir: RulesDir(cfg), URL: cfg.Rules.Feed.URL, Keys: keys, Version: version.Version,
		Baseline: rulesbundle.Bundle, BaseSig: rulesbundle.Signature, AutoUpdate: cfg.Rules.Feed.AutoUpdate, Interval: iv}, nil
}

// Engine builds the rules engine for this install: managed rules from m, custom rules, config
// overrides and (when db is not nil) the console's overrides. The returned error lists skipped
// rules; the engine is usable whenever it is not nil.
func Engine(cfg *config.Config, m *Manager, db rules.OverrideStore) (*rules.Set, error) {
	ov := map[string]rules.Override{}
	for id, o := range cfg.Rules.Overrides {
		ov[id] = rules.Override{Enabled: o.Enabled, Action: o.Action, Mode: o.Mode}
	}
	opts := rules.Options{Mode: cfg.Rules.Mode, CustomDir: CustomDir(cfg), Config: ov, DB: db}
	if m != nil {
		opts.Managed, opts.Fingerprint = m.ManagedRules, m.Fingerprint
	}
	return rules.New(opts)
}
