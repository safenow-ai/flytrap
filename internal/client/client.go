// Package client talks to a trap server's admin API (used by the CLI and the lab).
package client

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"
	"time"

	"github.com/safenow-ai/flytrap/internal/config"
	"github.com/safenow-ai/flytrap/internal/decoys"
	"github.com/safenow-ai/flytrap/internal/model"
	"github.com/safenow-ai/flytrap/internal/store"
	"github.com/safenow-ai/flytrap/internal/trap"
)

// Client is an admin API client.
type Client struct {
	Base  string
	Token string
	HTTP  *http.Client
}

// FromConfig uses $FLYTRAP_SERVER / the dashboard address and the admin token in the data dir.
func FromConfig(c *config.Config) (*Client, error) {
	tok, err := config.AdminToken(c.Home)
	if err != nil {
		return nil, err
	}
	return &Client{Base: c.ServerURL(), Token: tok, HTTP: &http.Client{Timeout: 60 * time.Second}}, nil
}

// ErrNotRunning is returned when the trap server can't be reached.
type ErrNotRunning struct {
	Base string
	Err  error
}

func (e ErrNotRunning) Error() string {
	return fmt.Sprintf("can't reach the trap server at %s (start it with `flytrap up`): %v", e.Base, e.Err)
}

// HTTPError is a non-2xx answer from the trap server.
type HTTPError struct {
	Method, Path string
	Status       int
	Message      string // the answer's "error" field, if any
}

func (e *HTTPError) Error() string {
	if e.Message != "" {
		return fmt.Sprintf("%s %s: %s", e.Method, e.Path, e.Message)
	}
	return fmt.Sprintf("%s %s: HTTP %d", e.Method, e.Path, e.Status)
}

// IsStatus reports whether err is an HTTPError with that status.
func IsStatus(err error, status int) bool {
	var he *HTTPError
	return errors.As(err, &he) && he.Status == status
}

func (c *Client) do(method, path string, in, out any) error {
	var body io.Reader
	if in != nil {
		b, err := json.Marshal(in)
		if err != nil {
			return err
		}
		body = bytes.NewReader(b)
	}
	// Base may carry a path prefix (https://host/some/prefix): every request goes to Base + path.
	req, err := http.NewRequest(method, strings.TrimRight(c.Base, "/")+path, body)
	if err != nil {
		return err
	}
	req.Header.Set("Authorization", "Bearer "+c.Token)
	if in != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	resp, err := c.HTTP.Do(req)
	if err != nil {
		return ErrNotRunning{c.Base, err}
	}
	defer resp.Body.Close()
	raw, _ := io.ReadAll(io.LimitReader(resp.Body, 32<<20))
	if resp.StatusCode/100 != 2 {
		he := &HTTPError{Method: method, Path: path, Status: resp.StatusCode}
		var e struct {
			Error string `json:"error"`
		}
		if json.Unmarshal(raw, &e) == nil {
			he.Message = e.Error
		}
		return he
	}
	if out == nil {
		return nil
	}
	if s, ok := out.(*string); ok {
		*s = string(raw)
		return nil
	}
	return json.Unmarshal(raw, out)
}

// Materials reserves (or previews) decoy values.
func (c *Client) Materials(req decoys.Request) ([]decoys.Materials, error) {
	var out []decoys.Materials
	return out, c.do(http.MethodPost, "/api/materials", req, &out)
}

// Activate records planted decoys in the manifest.
func (c *Client) Activate(ds []*model.Decoy) error {
	return c.do(http.MethodPost, "/api/decoys/activate", map[string]any{"decoys": ds}, nil)
}

// Manifest lists planted decoys.
func (c *Client) Manifest() ([]*model.Decoy, error) {
	var out []*model.Decoy
	return out, c.do(http.MethodGet, "/api/decoys", nil, &out)
}

// MarkRemoved marks a decoy removed.
func (c *Client) MarkRemoved(id string) error {
	return c.do(http.MethodPost, "/api/decoys/"+url.PathEscape(id)+"/remove", nil, nil)
}

// Quiet asks the server to ignore file-open reports for these decoys for a while (flytrap plant and
// remove read and rewrite decoy files themselves).
func (c *Client) Quiet(ids []string, d time.Duration) error {
	if len(ids) == 0 {
		return nil
	}
	return c.do(http.MethodPost, "/api/decoys/quiet", map[string]any{"decoy_ids": ids, "seconds": int(d.Seconds())}, nil)
}

// FileOpen reports a decoy file opened on this host (flytrap watch).
func (c *Client) FileOpen(fo trap.FileOpen) (trap.FileOpenResult, error) {
	var out trap.FileOpenResult
	return out, c.do(http.MethodPost, "/api/file-open", fo, &out)
}

// Status returns the server status.
func (c *Client) Status() (trap.Status, error) {
	var out trap.Status
	return out, c.do(http.MethodGet, "/api/status", nil, &out)
}

// Test fires a test trip.
func (c *Client) Test() (trap.TestResult, error) {
	var out trap.TestResult
	return out, c.do(http.MethodPost, "/api/test", nil, &out)
}

// Allowlist exports scanner allowlists.
func (c *Client) Allowlist(format string) (string, error) {
	var out string
	return out, c.do(http.MethodGet, "/api/allowlist?format="+url.QueryEscape(format), nil, &out)
}

// Incidents lists incidents.
func (c *Client) Incidents(limit int) ([]*model.Incident, error) {
	var out []*model.Incident
	return out, c.do(http.MethodGet, fmt.Sprintf("/api/incidents?limit=%d", limit), nil, &out)
}

// IncidentDetail is an incident with its events.
type IncidentDetail struct {
	Incident *model.Incident `json:"incident"`
	Events   []model.Event   `json:"events"`
}

// Incident returns one incident with its events.
func (c *Client) Incident(id string) (IncidentDetail, error) {
	var out IncidentDetail
	return out, c.do(http.MethodGet, "/api/incidents/"+url.PathEscape(id), nil, &out)
}

// AWSInfo is GET /api/aws.
type AWSInfo struct {
	IngestURL    string         `json:"ingest_url"`
	IngestHeader string         `json:"ingest_header"`
	IngestSecret string         `json:"ingest_secret"`
	Keys         []store.AWSKey `json:"keys"`
}

// AWS returns the CloudTrail ingest settings and the canary key pool.
func (c *Client) AWS() (AWSInfo, error) {
	var out AWSInfo
	return out, c.do(http.MethodGet, "/api/aws", nil, &out)
}

// AddAWSKeys registers canary keys.
func (c *Client) AddAWSKeys(keys []store.AWSKey) error {
	return c.do(http.MethodPost, "/api/aws/keys", keys, nil)
}

// WaitReady polls until the server answers or the timeout passes.
func (c *Client) WaitReady(timeout time.Duration) error {
	deadline := time.Now().Add(timeout)
	for {
		_, err := c.Status()
		if err == nil || time.Now().After(deadline) {
			return err
		}
		if !strings.Contains(err.Error(), "can't reach") {
			return err
		}
		time.Sleep(150 * time.Millisecond)
	}
}
