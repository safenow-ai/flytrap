package trap

import (
	"encoding/json"
	"fmt"
	"net/http"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/safenow-ai/flytrap/internal/model"
)

// streamBuffer is how far a stream client may fall behind before it is disconnected.
const streamBuffer = 256

type streamMsg struct {
	typ  string // event | rule-hit | incident
	id   string
	data []byte
}

type streamSub struct {
	ch    chan streamMsg
	types map[string]bool // nil = all
}

// broker fans recorded events and incidents out to /api/v1/stream clients.
type broker struct {
	mu     sync.Mutex
	subs   map[*streamSub]bool
	closed bool
}

func newBroker() *broker { return &broker{subs: map[*streamSub]bool{}} }

func (b *broker) subscribe(types map[string]bool) *streamSub {
	b.mu.Lock()
	defer b.mu.Unlock()
	s := &streamSub{ch: make(chan streamMsg, streamBuffer), types: types}
	if b.closed {
		close(s.ch)
		return s
	}
	b.subs[s] = true
	return s
}

func (b *broker) unsubscribe(s *streamSub) {
	b.mu.Lock()
	defer b.mu.Unlock()
	if b.subs[s] {
		delete(b.subs, s)
		close(s.ch)
	}
}

func (b *broker) active() bool {
	b.mu.Lock()
	defer b.mu.Unlock()
	return len(b.subs) > 0
}

func (b *broker) publish(m streamMsg) {
	b.mu.Lock()
	defer b.mu.Unlock()
	for s := range b.subs {
		if s.types != nil && !s.types[m.typ] {
			continue
		}
		select {
		case s.ch <- m:
		default: // too far behind: drop the client, it reconnects and refetches
			delete(b.subs, s)
			close(s.ch)
		}
	}
}

func (b *broker) close() {
	b.mu.Lock()
	defer b.mu.Unlock()
	b.closed = true
	for s := range b.subs {
		delete(b.subs, s)
		close(s.ch)
	}
}

// published is called by Record after an event joined an incident.
func (v *apiV1) published(e model.Event, inc *model.Incident) {
	v.events.With(e.Kind).Inc()
	if !v.stream.active() {
		return
	}
	typ := "event"
	if e.Kind == "rule-hit" {
		typ = "rule-hit"
	}
	if b, err := json.Marshal(toAPIEvent(e, inc.Verdict.Label)); err == nil {
		v.stream.publish(streamMsg{typ: typ, id: strconv.FormatInt(e.ID, 10), data: b})
	}
	if b, err := json.Marshal(v.incidents([]*model.Incident{inc})[0]); err == nil {
		v.stream.publish(streamMsg{typ: "incident", data: b})
	}
}

func (v *apiV1) streamHandler(w http.ResponseWriter, r *http.Request) {
	fl, ok := w.(http.Flusher)
	if !ok {
		http.Error(w, "streaming unsupported", 500)
		return
	}
	var types map[string]bool
	if t := r.URL.Query().Get("types"); t != "" {
		types = map[string]bool{}
		for _, x := range strings.Split(t, ",") {
			switch x = strings.TrimSpace(x); x {
			case "event", "rule-hit", "incident", "decoys":
				types[x] = true
			case "":
			default:
				http.Error(w, "types: event, rule-hit, incident, decoys", http.StatusBadRequest)
				return
			}
		}
	}
	w.Header().Set("Content-Type", "text/event-stream")
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("X-Accel-Buffering", "no")
	sub := v.stream.subscribe(types)
	defer v.stream.unsubscribe(sub)
	// The 0.2 hub carries "decoys" when the manifest changes (plant, remove, chained decoys).
	hub := v.s.hub.subscribe()
	defer v.s.hub.unsubscribe(hub)
	fmt.Fprint(w, "retry: 3000\n\n")
	fl.Flush()
	ping := time.NewTicker(25 * time.Second)
	defer ping.Stop()
	for {
		select {
		case <-r.Context().Done():
			return
		case m, ok := <-sub.ch:
			if !ok {
				return
			}
			fmt.Fprintf(w, "event: %s\n", m.typ)
			if m.id != "" {
				fmt.Fprintf(w, "id: %s\n", m.id)
			}
			fmt.Fprintf(w, "data: %s\n\n", m.data)
			fl.Flush()
		case id, ok := <-hub:
			if !ok {
				return
			}
			if id == "decoys" && (types == nil || types["decoys"]) {
				fmt.Fprint(w, "event: decoys\ndata: {}\n\n")
				fl.Flush()
			}
		case <-ping.C:
			fmt.Fprint(w, ": ping\n\n")
			fl.Flush()
		}
	}
}
