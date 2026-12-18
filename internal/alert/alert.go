// Package alert sends one alert per incident to Slack, Discord, email and webhooks, editing it as the
// incident grows, and writes every event as a JSON line for any SIEM.
package alert

import (
	"context"
	"fmt"
	"log"
	"strings"
	"sync"
	"time"

	"github.com/safenow-ai/flytrap/internal/attrib"
	"github.com/safenow-ai/flytrap/internal/model"
)

// Alert is what every channel renders.
type Alert struct {
	Incident     *model.Incident
	Decoys       []*model.Decoy // decoys touched, in the order they were first touched
	Steps        []string       // the visitor's path, oldest first
	Update       bool           // an edit of an alert already sent
	LabelChanged bool
	DashboardURL string
}

// Title is the one-line headline, e.g. "AI agent caught: followed 3 decoys, acted on a tripwire".
func (a Alert) Title() string {
	in := a.Incident
	if in.Test {
		return "Flytrap test alert: the pipeline works"
	}
	var bits []string
	if n := len(a.Decoys); n == 1 {
		bits = append(bits, "touched 1 decoy")
	} else if n > 1 {
		bits = append(bits, fmt.Sprintf("touched %d decoys", n))
	}
	for _, e := range in.Verdict.Evidence {
		if e == "tripwire_followed" {
			bits = append(bits, "acted on a tripwire")
		}
	}
	head := model.LabelText(in.Verdict.Label)
	switch in.Verdict.Label {
	case model.LabelUnknown:
		head = "Decoy tripped"
	default:
		head += " caught"
	}
	if len(bits) == 0 {
		return head
	}
	return head + ": " + strings.Join(bits, ", ")
}

// FirstStep says what the defender should do first. The location of the first decoy touched tells
// them where the attacker already has access.
func (a Alert) FirstStep() string {
	if a.Incident.Test {
		return "Nothing to do. This is what a real alert looks like."
	}
	for _, d := range a.Decoys {
		loc := d.Location
		if d.ParentID != "" && d.Meta["parent_location"] != "" {
			loc = d.Meta["parent_location"]
		}
		if loc == "" {
			continue
		}
		if a.Incident.Internal {
			return fmt.Sprintf("An internal source touched a decoy at %s. Check which of your own agents or scanners did this.", loc)
		}
		return fmt.Sprintf("The visitor can read %s. Treat everything stored there as exposed: rotate real secrets in it and review who has access.", loc)
	}
	return "Check where this source got the decoy from and rotate real secrets nearby."
}

// Text is the plain-text body shared by channels (email, webhook, response hooks).
func (a Alert) Text() string { return a.render(stylePlain) }

// style is how visitor-supplied values (user agent, self-report) are rendered. They are cleaned of
// control characters when recorded; chat channels additionally get them as inert code spans.
type style int

const (
	stylePlain style = iota
	styleSlack
	styleDiscord
)

// value renders one visitor-supplied string. In Slack and Discord it becomes a code span with any
// backticks removed, so markdown, links and mentions in it are shown, not interpreted; Slack also
// needs &, < and > escaped because it parses <...> control sequences (mentions, links) everywhere.
func (st style) value(v string) string {
	switch st {
	case styleSlack, styleDiscord:
		v = strings.ReplaceAll(v, "`", "")
		v = strings.TrimSpace(v)
		if v == "" {
			return "(blank)"
		}
		if st == styleSlack {
			v = strings.NewReplacer("&", "&amp;", "<", "&lt;", ">", "&gt;").Replace(v)
		}
		return "`" + v + "`"
	}
	return v
}

// SelfReportLine formats a self-report as "client x · model y · ...", or "" when there is none.
func SelfReportLine(sr map[string]string) string { return stylePlain.selfReport(sr) }

func (st style) selfReport(sr map[string]string) string {
	var parts []string
	for _, k := range attrib.Keys {
		if v := sr[k]; v != "" {
			parts = append(parts, k+" "+st.value(v))
		}
	}
	return strings.Join(parts, " · ")
}

func (a Alert) render(st style) string {
	in := a.Incident
	var b strings.Builder
	fmt.Fprintf(&b, "%s\n", a.Title())
	fmt.Fprintf(&b, "Verdict: %s (confidence %.0f%%, a judgment, not a certainty)\n", model.LabelText(in.Verdict.Label), in.Verdict.Confidence*100)
	if len(in.Verdict.Evidence) > 0 {
		fmt.Fprintf(&b, "Evidence: %s\n", strings.Join(in.Verdict.Evidence, ", "))
	}
	src := in.SourceIP
	if in.UserAgent != "" {
		src += " · " + st.value(attrib.Clean(in.UserAgent))
	}
	fmt.Fprintf(&b, "Source: %s\n", src)
	if line := st.selfReport(in.Attribution); line != "" {
		fmt.Fprintf(&b, "Self-reported (unverified): %s\n", line)
	}
	for _, d := range a.Decoys {
		fmt.Fprintf(&b, "Touched: %s (%s) planted at %s\n", d.ID, d.Type, d.Location)
	}
	fmt.Fprintf(&b, "Events: %d since %s", in.EventCount, in.FirstSeen.Format(time.RFC3339))
	if in.TarpitRequests > 0 {
		fmt.Fprintf(&b, " · tarpit absorbed %d requests, %.0fs", in.TarpitRequests, in.TarpitSeconds)
	}
	fmt.Fprintf(&b, "\nFirst step: %s\n", a.FirstStep())
	if a.DashboardURL != "" {
		fmt.Fprintf(&b, "Details: %s/incidents/%s\n", strings.TrimRight(a.DashboardURL, "/"), in.ID)
	}
	return b.String()
}

// Notifier is one alert channel. ref is the channel's reference to the message already sent for this
// incident ("" for a new incident); Send returns the reference to keep.
type Notifier interface {
	Name() string
	Send(ctx context.Context, a Alert, ref string) (string, error)
}

// ChannelStatus is shown on the dashboard health page.
type ChannelStatus struct {
	Name      string    `json:"name"`
	LastOK    time.Time `json:"last_ok"`
	LastError string    `json:"last_error,omitempty"`
	LastErrAt time.Time `json:"last_error_at"`
}

// Manager decides when to send or edit an incident's alert and rate-limits edits.
type Manager struct {
	Notifiers   []Notifier
	MinInterval time.Duration
	// Build returns the current alert for an incident (called again when a delayed edit fires).
	Build func(incidentID string) (Alert, error)
	// SaveState stores per-channel message references.
	SaveState func(incidentID string, state map[string]string) error

	mu     sync.Mutex
	inc    map[string]*incState
	status map[string]*ChannelStatus
}

type incState struct {
	sent      bool
	label     string
	bucket    int
	lastSent  time.Time
	timer     *time.Timer
	refs      map[string]string
	inFlight  bool
	needAgain bool
}

func bucket(n int) int {
	switch {
	case n >= 100:
		return 4
	case n >= 20:
		return 3
	case n >= 5:
		return 2
	default:
		return 1
	}
}

// Notify is called after every change to an incident. It sends the first alert at once and edits it
// when the verdict changes or the incident grows past 5, 20 or 100 events, at most once per
// MinInterval.
func (m *Manager) Notify(incidentID string) {
	if len(m.Notifiers) == 0 {
		return
	}
	a, err := m.Build(incidentID)
	if err != nil {
		log.Printf("alert: build %s: %v", incidentID, err)
		return
	}
	m.mu.Lock()
	if m.inc == nil {
		m.inc = map[string]*incState{}
	}
	st := m.inc[incidentID]
	if st == nil {
		st = &incState{refs: map[string]string{}}
		for k, v := range a.Incident.AlertState {
			st.refs[k] = v
		}
		st.sent = len(st.refs) > 0
		m.inc[incidentID] = st
	}
	changed := !st.sent || st.label != a.Incident.Verdict.Label || st.bucket != bucket(a.Incident.EventCount)
	if !changed {
		m.mu.Unlock()
		return
	}
	if st.inFlight {
		st.needAgain = true
		m.mu.Unlock()
		return
	}
	wait := time.Until(st.lastSent.Add(m.MinInterval))
	if st.sent && wait > 0 {
		if st.timer == nil {
			st.timer = time.AfterFunc(wait, func() {
				m.mu.Lock()
				st.timer = nil
				m.mu.Unlock()
				m.Notify(incidentID)
			})
		}
		m.mu.Unlock()
		return
	}
	st.inFlight = true
	a.Update = st.sent
	a.LabelChanged = st.sent && st.label != a.Incident.Verdict.Label
	refs := map[string]string{}
	for k, v := range st.refs {
		refs[k] = v
	}
	m.mu.Unlock()

	newRefs := m.SendAll(context.Background(), a, refs)

	m.mu.Lock()
	st.inFlight = false
	st.sent = true
	st.label = a.Incident.Verdict.Label
	st.bucket = bucket(a.Incident.EventCount)
	st.lastSent = time.Now()
	st.refs = newRefs
	again := st.needAgain
	st.needAgain = false
	m.mu.Unlock()
	if m.SaveState != nil {
		if err := m.SaveState(incidentID, newRefs); err != nil {
			log.Printf("alert: save state: %v", err)
		}
	}
	if again {
		go m.Notify(incidentID)
	}
}

// SendAll sends to every channel in parallel and returns the updated references. Errors are recorded
// in channel status.
func (m *Manager) SendAll(ctx context.Context, a Alert, refs map[string]string) map[string]string {
	ctx, cancel := context.WithTimeout(ctx, 15*time.Second)
	defer cancel()
	out := map[string]string{}
	var mu sync.Mutex
	var wg sync.WaitGroup
	for _, n := range m.Notifiers {
		wg.Add(1)
		go func(n Notifier) {
			defer wg.Done()
			mu.Lock()
			ref := refs[n.Name()]
			mu.Unlock()
			newRef, err := n.Send(ctx, a, ref)
			m.record(n.Name(), err)
			mu.Lock()
			defer mu.Unlock()
			if err != nil {
				log.Printf("alert: %s: %v", n.Name(), err)
				newRef = ref
			}
			if newRef != "" {
				out[n.Name()] = newRef
			}
		}(n)
	}
	wg.Wait()
	return out
}

func (m *Manager) record(name string, err error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.status == nil {
		m.status = map[string]*ChannelStatus{}
	}
	st := m.status[name]
	if st == nil {
		st = &ChannelStatus{Name: name}
		m.status[name] = st
	}
	if err != nil {
		st.LastError, st.LastErrAt = err.Error(), time.Now()
	} else {
		st.LastOK, st.LastError = time.Now(), ""
	}
}

// Status returns the state of every configured channel.
func (m *Manager) Status() []ChannelStatus {
	m.mu.Lock()
	defer m.mu.Unlock()
	var out []ChannelStatus
	for _, n := range m.Notifiers {
		if st := m.status[n.Name()]; st != nil {
			out = append(out, *st)
		} else {
			out = append(out, ChannelStatus{Name: n.Name()})
		}
	}
	return out
}
