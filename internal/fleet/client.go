package fleet

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"runtime"
	"strconv"
	"strings"
	"time"

	"github.com/safenow-ai/flytrap/internal/version"
)

// HTTPError is a non-2xx answer from the management server.
type HTTPError struct {
	Status     int
	Message    string
	RetryAfter time.Duration // from a Retry-After header (seconds form), 0 if none
}

func (e *HTTPError) Error() string {
	if e.Message != "" {
		return fmt.Sprintf("HTTP %d: %s", e.Status, e.Message)
	}
	return fmt.Sprintf("HTTP %d", e.Status)
}

// Unauthorized reports whether err is a 401 from the server (unknown, revoked or wrong token).
func Unauthorized(err error) bool {
	var he *HTTPError
	return errors.As(err, &he) && he.Status == http.StatusUnauthorized
}

// NewHTTPClient is the connector's HTTP client: a 30 s timeout and no redirects (a redirect could
// carry the sensor token somewhere else).
func NewHTTPClient() *http.Client {
	return &http.Client{Timeout: DefaultTimeout, CheckRedirect: func(*http.Request, []*http.Request) error {
		return http.ErrUseLastResponse
	}}
}

// UserAgent is sent with every request.
func UserAgent() string { return "flytrap/" + version.Version }

// post sends a JSON body and decodes a JSON answer. token "" sends no Authorization header.
func post(ctx context.Context, hc *http.Client, url, token string, body []byte, out any) error {
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, url, bytes.NewReader(body))
	if err != nil {
		return err
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Accept", "application/json")
	req.Header.Set("User-Agent", UserAgent())
	if token != "" {
		req.Header.Set("Authorization", "Bearer "+token)
	}
	resp, err := hc.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	raw, err := io.ReadAll(io.LimitReader(resp.Body, maxResponse+1))
	if err != nil {
		return err
	}
	if resp.StatusCode/100 != 2 {
		he := &HTTPError{Status: resp.StatusCode}
		var e struct {
			Error string `json:"error"`
		}
		if json.Unmarshal(raw, &e) == nil {
			he.Message = clip(e.Error, 300)
		}
		if s, err := strconv.Atoi(strings.TrimSpace(resp.Header.Get("Retry-After"))); err == nil && s > 0 {
			he.RetryAfter = time.Duration(s) * time.Second
		}
		return he
	}
	if len(raw) > maxResponse {
		return fmt.Errorf("answer larger than %d bytes", maxResponse)
	}
	if out == nil {
		return nil
	}
	if err := json.Unmarshal(raw, out); err != nil {
		return fmt.Errorf("invalid answer: %w", err)
	}
	return nil
}

func clip(s string, n int) string {
	s = strings.ToValidUTF8(s, "")
	if len(s) > n {
		return s[:n] + "…"
	}
	return s
}

// Enroll exchanges an enrollment token for sensor credentials (POST {url}/enroll). Enrolling again
// with the same name re-binds that sensor and rotates its token.
func Enroll(ctx context.Context, hc *http.Client, rawURL, enrollToken, name, hostname string) (Credentials, EnrollResponse, error) {
	u, err := CheckURL(rawURL)
	if err != nil {
		return Credentials{}, EnrollResponse{}, err
	}
	if enrollToken == "" {
		return Credentials{}, EnrollResponse{}, errors.New("an enrollment token is required")
	}
	if name == "" {
		name = hostname
	}
	if hc == nil {
		hc = NewHTTPClient()
	}
	body, _ := json.Marshal(EnrollRequest{EnrollToken: enrollToken, Name: name, Hostname: hostname, Version: version.Version,
		OS: runtime.GOOS, Arch: runtime.GOARCH})
	var out EnrollResponse
	if err := post(ctx, hc, u+"/enroll", "", body, &out); err != nil {
		return Credentials{}, out, fmt.Errorf("enroll at %s: %w", u, err)
	}
	if out.SensorToken == "" {
		return Credentials{}, out, fmt.Errorf("enroll at %s: the answer has no sensor_token", u)
	}
	if out.Name == "" {
		out.Name = name
	}
	return Credentials{URL: u, SensorID: out.SensorID, SensorToken: out.SensorToken, Name: out.Name}, out, nil
}
