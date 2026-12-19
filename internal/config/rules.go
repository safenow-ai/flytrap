package config

import "time"

// Rules configures the rules engine and the managed rules feed (docs/rules.md).
type Rules struct {
	// Mode "enforce" (default) lets each rule's own mode apply; "log" runs every rule simulate-only.
	Mode string `yaml:"mode"`
	// CustomDir holds custom rules (*.yaml). Default: <home>/rules/custom.
	CustomDir string `yaml:"custom_dir"`
	// Overrides change a rule's enabled, action or mode by ID. Overrides made in the console are
	// stored in the database and win over these.
	Overrides map[string]RuleOverride `yaml:"overrides"`
	Feed      struct {
		// URL of the feed's latest.json.
		URL string `yaml:"url"`
		// AutoUpdate lets `flytrap up` check the feed every Interval (with jitter).
		AutoUpdate bool     `yaml:"auto_update"`
		Interval   Duration `yaml:"interval"`
		// PublicKeys are extra trusted ed25519 keys (base64), e.g. for an enterprise feed. The keys
		// built into the binary are always trusted.
		PublicKeys []string `yaml:"public_keys"`
	} `yaml:"feed"`
}

// RuleOverride is one rule's override in the config file. Unset fields keep the rule's value.
type RuleOverride struct {
	Enabled *bool   `yaml:"enabled"`
	Action  *string `yaml:"action"`
	Mode    *string `yaml:"mode"`
}

// DefaultFeedURL is the public feed: latest.json attached to the newest release of
// safenow-ai/flytrap-rules.
const DefaultFeedURL = "https://github.com/safenow-ai/flytrap-rules/releases/latest/download/latest.json"

func defaultRules(r *Rules) {
	r.Mode = "enforce"
	r.Feed.URL = DefaultFeedURL
	r.Feed.AutoUpdate = true
	r.Feed.Interval = Duration{24 * time.Hour}
}
