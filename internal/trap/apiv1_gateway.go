package trap

import (
	"encoding/json"
	"errors"
	"net/http"
	"sort"
	"sync"
	"time"

	"github.com/safenow-ai/flytrap/internal/metrics"
	"github.com/safenow-ai/flytrap/internal/model"
	"github.com/safenow-ai/flytrap/internal/store"
)

// GatewayReport is what a gateway sends to POST /api/v1/gateway/report every few seconds: the
// events it recorded (decoy touches and rule hits) and a stats snapshot.
type GatewayReport struct {
	Instance GatewayInstance `json:"instance"`
	Events   []model.Event   `json:"events"`
}

// GatewayInstance is one gateway's stats snapshot.
type GatewayInstance struct {
	ID            string            `json:"id"`
	Version       string            `json:"version"`
	Mode          string            `json:"mode"` // in-process | remote
	Listen        string            `json:"listen"`
	StartedAt     time.Time         `json:"started_at"`
	Routes        []GatewayRoute    `json:"routes"`
	RPS           float64           `json:"rps"`
	Sessions      int               `json:"sessions"`
	Requests      uint64            `json:"requests"`
	Actions       map[string]uint64 `json:"actions"`
	EngineErrors  uint64            `json:"engine_errors"`
	EventsDropped uint64            `json:"events_dropped"`
	// Overhead and Upstream are metrics.Window bucket counts over the last 5 minutes (ms).
	Overhead []uint64 `json:"overhead_buckets"`
	Upstream []uint64 `json:"upstream_buckets"`
}

// GatewayRoute is one route and its upstream's health.
type GatewayRoute struct {
	Host      string `json:"host"`
	Upstream  string `json:"upstream"`
	Healthy   bool   `json:"healthy"`
	LastError string `json:"last_error"`
}

// GatewayReportResult answers a report: for each event, in order, its incident and verdict.
type GatewayReportResult struct {
	Results []GatewayEventResult `json:"results"`
}

// GatewayEventResult is the incident an event joined ("" when it was dropped by the rate limit).
type GatewayEventResult struct {
	IncidentID   string  `json:"incident_id"`
	Label        string  `json:"label"`
	Confidence   float64 `json:"confidence"`
	SelfReported bool    `json:"self_reported"`
}

const (
	gatewayStale = 60 * time.Second
	gatewayDrop  = 10 * time.Minute
	maxReport    = 2000
)

type gatewayRegistry struct {
	mu        sync.Mutex
	instances map[string]*gwState
}

type gwState struct {
	inst GatewayInstance
	last time.Time
}

func newGatewayRegistry() *gatewayRegistry { return &gatewayRegistry{instances: map[string]*gwState{}} }

func (g *gatewayRegistry) update(inst GatewayInstance, now time.Time) {
	g.mu.Lock()
	defer g.mu.Unlock()
	inst.StartedAt = inst.StartedAt.UTC()
	g.instances[inst.ID] = &gwState{inst: inst, last: now.UTC()}
}

func (g *gatewayRegistry) any() bool {
	g.mu.Lock()
	defer g.mu.Unlock()
	return len(g.instances) > 0
}

type msPair struct {
	P50 float64 `json:"p50"`
	P99 float64 `json:"p99"`
}

type apiGatewayInstance struct {
	ID            string            `json:"id"`
	Version       string            `json:"version"`
	Mode          string            `json:"mode"`
	Listen        string            `json:"listen"`
	StartedAt     time.Time         `json:"started_at"`
	LastReport    time.Time         `json:"last_report"`
	Stale         bool              `json:"stale"`
	Routes        []GatewayRoute    `json:"routes"`
	RPS           float64           `json:"rps"`
	Sessions      int               `json:"sessions"`
	Requests      uint64            `json:"requests"`
	OverheadMS    msPair            `json:"overhead_ms"`
	UpstreamMS    msPair            `json:"upstream_ms"`
	Actions       map[string]uint64 `json:"actions"`
	EngineErrors  uint64            `json:"engine_errors"`
	EventsDropped uint64            `json:"events_dropped"`
}

var gatewayActions = []string{"pass", "decoy", "misdirect", "tarpit", "block", "skip"}

func fullActions(m map[string]uint64) map[string]uint64 {
	out := map[string]uint64{}
	for _, a := range gatewayActions {
		out[a] = 0
	}
	for k, v := range m {
		out[k] += v
	}
	return out
}

func pair(b []uint64) msPair {
	return msPair{P50: round3(metrics.Percentile(b, 0.5)), P99: round3(metrics.Percentile(b, 0.99))}
}

func round3(f float64) float64 { return float64(int64(f*1000+0.5)) / 1000 }

// snapshot builds GET /api/v1/gateway.
func (g *gatewayRegistry) snapshot(configured bool, now time.Time) map[string]any {
	g.mu.Lock()
	defer g.mu.Unlock()
	insts := []apiGatewayInstance{}
	routes := []GatewayRoute{}
	var rps float64
	sessions := 0
	actions := fullActions(nil)
	over, up := make([]uint64, metrics.NumBuckets), make([]uint64, metrics.NumBuckets)
	ids := make([]string, 0, len(g.instances))
	for id, st := range g.instances {
		if now.Sub(st.last) > gatewayDrop {
			delete(g.instances, id)
			continue
		}
		ids = append(ids, id)
	}
	sort.Strings(ids)
	for _, id := range ids {
		st := g.instances[id]
		in := st.inst
		a := apiGatewayInstance{ID: in.ID, Version: in.Version, Mode: in.Mode, Listen: in.Listen, StartedAt: in.StartedAt, LastReport: st.last,
			Stale: now.Sub(st.last) > gatewayStale, Routes: in.Routes, RPS: in.RPS, Sessions: in.Sessions, Requests: in.Requests,
			OverheadMS: pair(in.Overhead), UpstreamMS: pair(in.Upstream), Actions: fullActions(in.Actions), EngineErrors: in.EngineErrors,
			EventsDropped: in.EventsDropped}
		if a.Routes == nil {
			a.Routes = []GatewayRoute{}
		}
		insts = append(insts, a)
		if a.Stale {
			continue
		}
		routes = mergeRoutes(routes, in.Routes)
		rps += in.RPS
		sessions += in.Sessions
		for k, v := range in.Actions {
			actions[k] += v
		}
		metrics.Merge(over, in.Overhead)
		metrics.Merge(up, in.Upstream)
	}
	return map[string]any{"configured": configured || len(insts) > 0, "instances": insts, "routes": routes, "rps": round3(rps),
		"sessions": sessions, "overhead_ms": pair(over), "upstream_ms": pair(up), "actions": actions}
}

// mergeRoutes adds routes, combining the same host+upstream from several instances (healthy only
// if every instance can reach it).
func mergeRoutes(have, add []GatewayRoute) []GatewayRoute {
	for _, r := range add {
		found := false
		for i := range have {
			if have[i].Host == r.Host && have[i].Upstream == r.Upstream {
				found = true
				have[i].Healthy = have[i].Healthy && r.Healthy
				if have[i].LastError == "" {
					have[i].LastError = r.LastError
				}
			}
		}
		if !found {
			have = append(have, r)
		}
	}
	return have
}

func (v *apiV1) gatewayStatus(w http.ResponseWriter, r *http.Request) {
	writeJSON(w, 200, v.gw.snapshot(v.s.cfg.Gateway.Configured(), time.Now()))
}

// RecordGatewayReport records a gateway's events and stats (also used in-process).
func (s *Server) RecordGatewayReport(rep GatewayReport) GatewayReportResult {
	if rep.Instance.ID != "" {
		s.v1.gw.update(rep.Instance, time.Now())
	}
	res := GatewayReportResult{Results: make([]GatewayEventResult, len(rep.Events))}
	for i, e := range rep.Events {
		if e.Kind == "test" || e.Kind == "" {
			continue
		}
		e.ID, e.IncidentID = 0, ""
		if e.Protocol == "" {
			e.Protocol = "http"
		}
		if e.DecoyID != "" {
			if _, err := s.st.GetDecoy(e.DecoyID); err != nil {
				e.DecoyID = "" // unknown decoy: keep the event, drop the reference
			}
		}
		inc, err := s.Record(e)
		if err != nil || inc == nil {
			continue
		}
		res.Results[i] = GatewayEventResult{IncidentID: inc.ID, Label: inc.Verdict.Label, Confidence: inc.Verdict.Confidence,
			SelfReported: len(inc.Attribution) > 0}
		s.saveGatewaySession(e, inc, rep.Instance.ID)
	}
	return res
}

func (s *Server) saveGatewaySession(e model.Event, inc *model.Incident, gateway string) {
	raw, ok := e.Detail["session"].(map[string]any)
	if !ok {
		return
	}
	id, _ := raw["id"].(string)
	if id == "" || len(id) > 80 {
		return
	}
	num := func(k string) int { f, _ := raw[k].(float64); return int(f) }
	age := time.Duration(num("age_s")) * time.Second
	action, _ := raw["action"].(string)
	g := store.GatewaySession{ID: id, IncidentID: inc.ID, Gateway: gateway, SourceIP: e.SourceIP, UserAgent: e.UserAgent,
		FirstSeen: e.Time.Add(-age), LastSeen: e.Time, Requests: num("requests"), DecoyHits: num("decoy_hits"), RuleHits: num("rule_hits"),
		Action: action, Stats: raw}
	if err := s.st.SaveGatewaySession(g); err != nil {
		s.logOnce("gateway session: " + err.Error())
	}
}

func (v *apiV1) gatewayReport(w http.ResponseWriter, r *http.Request) {
	var rep GatewayReport
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 16<<20)).Decode(&rep); err != nil {
		apiErr(w, 400, err)
		return
	}
	if len(rep.Events) > maxReport {
		apiErr(w, 400, errors.New("too many events in one report"))
		return
	}
	writeJSON(w, 200, v.s.RecordGatewayReport(rep))
}

// TarpitSlot takes a slot in the trap's concurrency-capped tarpit (an in-process gateway shares it).
// ok is false when every slot is busy; call release when done.
func (s *Server) TarpitSlot() (release func(), ok bool) {
	select {
	case s.tarpitSem <- struct{}{}:
		return func() { <-s.tarpitSem }, true
	default:
		return nil, false
	}
}
