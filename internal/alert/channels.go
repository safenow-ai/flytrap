package alert

import (
	"bytes"
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/smtp"
	"os"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/safenow-ai/flytrap/internal/attrib"
	"github.com/safenow-ai/flytrap/internal/config"
	"github.com/safenow-ai/flytrap/internal/model"
)

var httpClient = &http.Client{Timeout: 10 * time.Second}

func postJSON(ctx context.Context, method, url string, body any, headers map[string]string) ([]byte, error) {
	b, err := json.Marshal(body)
	if err != nil {
		return nil, err
	}
	req, err := http.NewRequestWithContext(ctx, method, url, bytes.NewReader(b))
	if err != nil {
		return nil, err
	}
	req.Header.Set("Content-Type", "application/json")
	for k, v := range headers {
		req.Header.Set(k, v)
	}
	resp, err := httpClient.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	out, _ := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	if resp.StatusCode/100 != 2 {
		return out, fmt.Errorf("%s %s: HTTP %d: %s", method, redact(url), resp.StatusCode, strings.TrimSpace(string(out)))
	}
	return out, nil
}

// redact keeps webhook secrets out of logs.
func redact(u string) string {
	if i := strings.Index(u, "://"); i >= 0 {
		if j := strings.Index(u[i+3:], "/"); j >= 0 {
			return u[:i+3+j] + "/…"
		}
	}
	return u
}

func colorFor(label string) int {
	switch label {
	case model.LabelAIAgent:
		return 0xD9480F
	case model.LabelScanner:
		return 0xF59F00
	case model.LabelHuman:
		return 0xC92A2A
	case model.LabelTest:
		return 0x2F9E44
	default:
		return 0x868E96
	}
}

// Slack posts with an incoming webhook, or with a bot token so the incident's message can be edited.
type Slack struct {
	WebhookURL, BotToken, Channel, APIBase string
}

func (Slack) Name() string { return "slack" }

func (s Slack) Send(ctx context.Context, a Alert, ref string) (string, error) {
	text := a.render(styleSlack)
	if s.BotToken != "" && s.Channel != "" {
		base := s.APIBase
		if base == "" {
			base = "https://slack.com/api"
		}
		auth := map[string]string{"Authorization": "Bearer " + s.BotToken}
		body := map[string]any{"channel": s.Channel, "text": text}
		method := "chat.postMessage"
		if ref != "" {
			body["ts"] = ref
			method = "chat.update"
		}
		out, err := postJSON(ctx, http.MethodPost, base+"/"+method, body, auth)
		if err != nil {
			return "", err
		}
		var r struct {
			OK    bool   `json:"ok"`
			TS    string `json:"ts"`
			Error string `json:"error"`
		}
		if err := json.Unmarshal(out, &r); err != nil {
			return "", err
		}
		if !r.OK {
			return "", fmt.Errorf("slack %s: %s", method, r.Error)
		}
		return r.TS, nil
	}
	// Incoming webhooks can't edit, so updates go out as a short follow-up.
	if ref != "" {
		text = "Update · " + text
	}
	if _, err := postJSON(ctx, http.MethodPost, s.WebhookURL, map[string]any{"text": text}, nil); err != nil {
		return "", err
	}
	return "sent", nil
}

// Discord posts with a webhook and edits the same message on updates.
type Discord struct{ WebhookURL string }

func (Discord) Name() string { return "discord" }

func (d Discord) Send(ctx context.Context, a Alert, ref string) (string, error) {
	body := map[string]any{
		"username": "Flytrap",
		"embeds": []map[string]any{{
			"title":       a.Title(),
			"description": a.render(styleDiscord),
			"color":       colorFor(a.Incident.Verdict.Label),
		}},
		// Visitor-supplied text is in the message: it must never ping anyone.
		"allowed_mentions": map[string]any{"parse": []string{}},
	}
	base := strings.SplitN(d.WebhookURL, "?", 2)[0]
	if ref != "" && ref != "sent" {
		_, err := postJSON(ctx, http.MethodPatch, base+"/messages/"+ref, body, nil)
		return ref, err
	}
	out, err := postJSON(ctx, http.MethodPost, base+"?wait=true", body, nil)
	if err != nil {
		return "", err
	}
	var r struct {
		ID string `json:"id"`
	}
	_ = json.Unmarshal(out, &r)
	if r.ID == "" {
		return "sent", nil
	}
	return r.ID, nil
}

// Webhook posts the incident as JSON. With a secret, the body is signed:
// X-Flytrap-Signature: sha256=<hex HMAC of the body>.
type Webhook struct{ URL, Secret string }

func (Webhook) Name() string { return "webhook" }

// Payload is the generic webhook body.
type Payload struct {
	Event     string          `json:"event"` // incident.created | incident.updated
	Title     string          `json:"title"`
	Text      string          `json:"text"`
	FirstStep string          `json:"first_step"`
	Incident  *model.Incident `json:"incident"`
	Decoys    []DecoyRef      `json:"decoys"`
}

// DecoyRef is a decoy without its planted content.
type DecoyRef struct {
	ID       string `json:"id"`
	Type     string `json:"type"`
	Location string `json:"location"`
}

// BuildPayload is shared by the webhook and response hooks.
func BuildPayload(a Alert) Payload {
	p := Payload{Event: "incident.created", Title: a.Title(), Text: a.Text(), FirstStep: a.FirstStep(), Incident: a.Incident, Decoys: []DecoyRef{}}
	if a.Update {
		p.Event = "incident.updated"
	}
	for _, d := range a.Decoys {
		p.Decoys = append(p.Decoys, DecoyRef{d.ID, d.Type, d.Location})
	}
	return p
}

func (w Webhook) Send(ctx context.Context, a Alert, ref string) (string, error) {
	p := BuildPayload(a)
	b, _ := json.Marshal(p)
	h := map[string]string{"User-Agent": "flytrap-webhook"}
	if w.Secret != "" {
		mac := hmac.New(sha256.New, []byte(w.Secret))
		mac.Write(b)
		h["X-Flytrap-Signature"] = "sha256=" + hex.EncodeToString(mac.Sum(nil))
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, w.URL, bytes.NewReader(b))
	if err != nil {
		return "", err
	}
	req.Header.Set("Content-Type", "application/json")
	for k, v := range h {
		req.Header.Set(k, v)
	}
	resp, err := httpClient.Do(req)
	if err != nil {
		return "", err
	}
	resp.Body.Close()
	if resp.StatusCode/100 != 2 {
		return "", fmt.Errorf("webhook %s: HTTP %d", redact(w.URL), resp.StatusCode)
	}
	return "sent", nil
}

// Email sends over SMTP on a new incident and when its verdict changes (not on every update).
type Email struct {
	Host     string
	Port     int
	Username string
	Password string
	From     string
	To       []string
}

func (Email) Name() string { return "email" }

func (e Email) Send(ctx context.Context, a Alert, ref string) (string, error) {
	if a.Update && !a.LabelChanged {
		return ref, nil
	}
	subj := "[Flytrap] " + a.Title()
	if a.Update {
		subj = "[Flytrap] Verdict changed: " + a.Title()
	}
	msg := "From: " + e.From + "\r\nTo: " + strings.Join(e.To, ", ") + "\r\nSubject: " + subj +
		"\r\nMIME-Version: 1.0\r\nContent-Type: text/plain; charset=utf-8\r\n\r\n" + strings.ReplaceAll(a.Text(), "\n", "\r\n")
	addr := net.JoinHostPort(e.Host, strconv.Itoa(e.Port))
	var auth smtp.Auth
	if e.Username != "" {
		auth = smtp.PlainAuth("", e.Username, e.Password, e.Host)
	}
	done := make(chan error, 1)
	go func() { done <- smtp.SendMail(addr, auth, e.From, e.To, []byte(msg)) }()
	select {
	case err := <-done:
		if err != nil {
			return "", err
		}
		return "sent", nil
	case <-ctx.Done():
		return "", ctx.Err()
	}
}

// FromConfig builds the configured notifiers.
func FromConfig(c *config.Config) []Notifier {
	var out []Notifier
	s := c.Alerts.Slack
	if s.WebhookURL != "" || (s.BotToken != "" && s.Channel != "") {
		out = append(out, Slack{s.WebhookURL, s.BotToken, s.Channel, s.APIBase})
	}
	if c.Alerts.Discord.WebhookURL != "" {
		out = append(out, Discord{c.Alerts.Discord.WebhookURL})
	}
	if c.Alerts.Webhook.URL != "" {
		out = append(out, Webhook{c.Alerts.Webhook.URL, c.Alerts.Webhook.Secret})
	}
	em := c.Alerts.Email
	if em.SMTPHost != "" && len(em.To) > 0 && em.From != "" {
		port := em.SMTPPort
		if port == 0 {
			port = 587
		}
		out = append(out, Email{em.SMTPHost, port, em.Username, em.Password, em.From, em.To})
	}
	return out
}

// JSONLog appends one JSON object per event (the documented event schema) for any SIEM.
type JSONLog struct {
	mu   sync.Mutex
	path string
}

// NewJSONLog returns nil when path is "-" or empty.
func NewJSONLog(path string) *JSONLog {
	if path == "" || path == "-" {
		return nil
	}
	return &JSONLog{path: path}
}

// Record is one JSON line.
type Record struct {
	IncidentID string        `json:"incident_id"`
	DecoyID    string        `json:"decoy_id"`
	DecoyType  string        `json:"decoy_type"`
	PlantedAt  string        `json:"planted_at"`
	Source     RecordSource  `json:"source"`
	Verdict    model.Verdict `json:"verdict"`
	Tarpit     RecordTarpit  `json:"tarpit"`
	FirstSeen  time.Time     `json:"first_seen"`
	Event      RecordEvent   `json:"event"`
	// Attribution is the incident's self-report so far (attacker-supplied, unverified).
	Attribution map[string]string `json:"attribution,omitempty"`
}

type RecordSource struct {
	IP        string `json:"ip"`
	ASN       string `json:"asn"`
	UserAgent string `json:"user_agent"`
}

type RecordTarpit struct {
	RequestsAbsorbed int     `json:"requests_absorbed"`
	SecondsAbsorbed  float64 `json:"seconds_absorbed"`
}

type RecordEvent struct {
	Kind       string            `json:"kind"`
	Protocol   string            `json:"protocol"`
	Method     string            `json:"method,omitempty"`
	Path       string            `json:"path,omitempty"`
	SelfReport map[string]string `json:"self_report,omitempty"`
	Time       time.Time         `json:"time"`
}

// NewRecord builds the JSON line for an event.
func NewRecord(e model.Event, in *model.Incident, d *model.Decoy) Record {
	r := Record{IncidentID: e.IncidentID, DecoyID: e.DecoyID, DecoyType: e.DecoyType,
		Source: RecordSource{IP: e.SourceIP, UserAgent: e.UserAgent},
		Event:  RecordEvent{Kind: e.Kind, Protocol: e.Protocol, Method: e.Method, Path: e.Path, SelfReport: attrib.FromDetail(e.Detail), Time: e.Time}}
	if d != nil {
		r.PlantedAt = d.Location
	}
	if in != nil {
		r.Source.ASN = in.ASN
		r.Verdict = in.Verdict
		r.Tarpit = RecordTarpit{in.TarpitRequests, in.TarpitSeconds}
		r.FirstSeen = in.FirstSeen
		r.Attribution = in.Attribution
	}
	if r.Verdict.Evidence == nil {
		r.Verdict.Evidence = []string{}
	}
	return r
}

// Write appends a record.
func (j *JSONLog) Write(r Record) error {
	if j == nil {
		return errors.New("json log disabled")
	}
	b, err := json.Marshal(r)
	if err != nil {
		return err
	}
	j.mu.Lock()
	defer j.mu.Unlock()
	f, err := os.OpenFile(j.path, os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0o600)
	if err != nil {
		return err
	}
	defer f.Close()
	_, err = f.Write(append(b, '\n'))
	return err
}
