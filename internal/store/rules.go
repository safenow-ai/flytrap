package store

import (
	"database/sql"
	"encoding/json"
	"errors"
	"time"
)

// RuleOverride is an operator's change to one rule: nil fields keep the rule's (or the config's)
// value. The console writes these; they win over overrides in the config file.
type RuleOverride struct {
	Enabled *bool   `json:"enabled,omitempty"`
	Action  *string `json:"action,omitempty"`
	Mode    *string `json:"mode,omitempty"`
}

// Empty reports whether the override changes nothing.
func (o RuleOverride) Empty() bool { return o.Enabled == nil && o.Action == nil && o.Mode == nil }

// The table is created on first use rather than in the main schema, so the rules engine can ship
// without touching the shared migration list.
const ruleOverridesTable = `CREATE TABLE IF NOT EXISTS rule_overrides (
  rule_id TEXT PRIMARY KEY, override TEXT NOT NULL DEFAULT '{}', updated_at INTEGER NOT NULL
)`

func (s *Store) ensureRuleOverrides() error {
	_, err := s.db.Exec(ruleOverridesTable)
	return err
}

// RuleOverrides returns every stored rule override, by rule ID.
func (s *Store) RuleOverrides() (map[string]RuleOverride, error) {
	if err := s.ensureRuleOverrides(); err != nil {
		return nil, err
	}
	rows, err := s.db.Query(`SELECT rule_id, override FROM rule_overrides`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := map[string]RuleOverride{}
	for rows.Next() {
		var id, raw string
		if err := rows.Scan(&id, &raw); err != nil {
			return nil, err
		}
		var o RuleOverride
		if err := json.Unmarshal([]byte(raw), &o); err != nil {
			continue
		}
		out[id] = o
	}
	return out, rows.Err()
}

// RuleOverride returns the stored override for one rule (ErrNotFound when there is none).
func (s *Store) RuleOverride(id string) (RuleOverride, error) {
	if err := s.ensureRuleOverrides(); err != nil {
		return RuleOverride{}, err
	}
	var raw string
	err := s.db.QueryRow(`SELECT override FROM rule_overrides WHERE rule_id=?`, id).Scan(&raw)
	if errors.Is(err, sql.ErrNoRows) {
		return RuleOverride{}, ErrNotFound
	}
	if err != nil {
		return RuleOverride{}, err
	}
	var o RuleOverride
	err = json.Unmarshal([]byte(raw), &o)
	return o, err
}

// SetRuleOverride stores (replaces) the override for one rule. An empty override deletes it.
func (s *Store) SetRuleOverride(id string, o RuleOverride) error {
	if err := s.ensureRuleOverrides(); err != nil {
		return err
	}
	if o.Empty() {
		_, err := s.db.Exec(`DELETE FROM rule_overrides WHERE rule_id=?`, id)
		return err
	}
	_, err := s.db.Exec(`INSERT INTO rule_overrides(rule_id, override, updated_at) VALUES(?,?,?)
		ON CONFLICT(rule_id) DO UPDATE SET override=excluded.override, updated_at=excluded.updated_at`,
		id, toJSON(o), ts(time.Now()))
	return err
}
