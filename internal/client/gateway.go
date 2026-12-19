package client

import (
	"net/http"
	"net/url"

	"github.com/safenow-ai/flytrap/internal/rules"
	"github.com/safenow-ai/flytrap/internal/trap"
)

// GatewayReport sends a gateway's events and stats to the trap server.
func (c *Client) GatewayReport(rep trap.GatewayReport) (trap.GatewayReportResult, error) {
	var out trap.GatewayReportResult
	return out, c.do(http.MethodPost, "/api/v1/gateway/report", rep, &out)
}

// RuleOverrides returns the overrides the trap server applies (its config merged with the
// console's), by rule ID. A standalone gateway applies the same ones.
func (c *Client) RuleOverrides() (map[string]rules.Override, error) {
	var out struct {
		Items []struct {
			ID       string          `json:"id"`
			Override *rules.Override `json:"override"`
		} `json:"items"`
	}
	if err := c.do(http.MethodGet, "/api/v1/rules", nil, &out); err != nil {
		return nil, err
	}
	m := map[string]rules.Override{}
	for _, it := range out.Items {
		if it.Override != nil && !it.Override.Empty() {
			m[it.ID] = *it.Override
		}
	}
	return m, nil
}

// SetRuleOverride replaces one rule's console override on the trap server.
func (c *Client) SetRuleOverride(id string, o rules.Override) error {
	body := map[string]any{"enabled": o.Enabled, "action": o.Action, "mode": o.Mode}
	return c.do(http.MethodPatch, "/api/v1/rules/"+url.PathEscape(id), body, nil)
}
