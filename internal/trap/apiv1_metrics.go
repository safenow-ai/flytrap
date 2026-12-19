package trap

import (
	"fmt"
	"io"
	"log"
	"sync"
	"time"

	"github.com/safenow-ai/flytrap/internal/model"
	"github.com/safenow-ai/flytrap/internal/store"
	"github.com/safenow-ai/flytrap/internal/version"
)

func (v *apiV1) registerMetrics() {
	s, r := v.s, v.reg
	r.GaugeFunc("flytrap_up", "1 while the trap server runs.", func() float64 { return 1 })
	r.Also(func(w io.Writer) {
		fmt.Fprintf(w, "# HELP flytrap_build_info Build version.\n# TYPE flytrap_build_info gauge\nflytrap_build_info{version=%q} 1\n", version.Version)
	})
	v.events = r.Counter("flytrap_events_total", "Events recorded, by kind.", "kind")
	r.CounterFunc("flytrap_events_dropped_total", "Events dropped by the per-source rate limit.", func() float64 { return float64(s.dropped.Load()) })
	r.GaugeFunc("flytrap_incidents_24h", "Incidents active in the last 24 hours (test incidents excluded).", func() float64 {
		return float64(s.st.CountIncidentsSince(time.Now().Add(-24 * time.Hour)))
	})
	r.Also(func(w io.Writer) {
		ds, err := s.st.ListDecoys(store.DecoyFilter{Statuses: []string{model.StatusActive, model.StatusRemoved}})
		if err != nil {
			return
		}
		n := map[string]int{model.StatusActive: 0, model.StatusRemoved: 0}
		for _, d := range ds {
			n[d.Status]++
		}
		fmt.Fprintf(w, "# HELP flytrap_decoys Decoys in the manifest, by status.\n# TYPE flytrap_decoys gauge\n")
		fmt.Fprintf(w, "flytrap_decoys{status=\"active\"} %d\nflytrap_decoys{status=\"removed\"} %d\n", n[model.StatusActive], n[model.StatusRemoved])
	})
	r.Also(func(w io.Writer) {
		e := v.rulesEngine()
		fmt.Fprintf(w, "# HELP flytrap_rules_loaded Rules loaded in the engine.\n# TYPE flytrap_rules_loaded gauge\n")
		n := 0
		if e != nil {
			n = len(e.Rules())
		}
		fmt.Fprintf(w, "flytrap_rules_loaded %d\n", n)
		if f := v.feedClient(); f != nil {
			fmt.Fprintf(w, "# HELP flytrap_rules_feed_info Installed rules version.\n# TYPE flytrap_rules_feed_info gauge\n")
			fmt.Fprintf(w, "flytrap_rules_feed_info{version=%q} 1\n", f.Status().Version)
		}
	})
	r.GaugeFunc("flytrap_gateway_instances", "Gateways that reported in the last minute.", func() float64 {
		v.gw.mu.Lock()
		defer v.gw.mu.Unlock()
		n := 0
		for _, st := range v.gw.instances {
			if time.Since(st.last) <= gatewayStale {
				n++
			}
		}
		return float64(n)
	})
}

// janitor purges old gateway sessions with the configured retention.
func (v *apiV1) janitor() {
	t := time.NewTicker(time.Hour)
	defer t.Stop()
	for {
		if days := v.s.cfg.RetentionDays; days > 0 {
			if err := v.s.st.PurgeGatewaySessions(time.Now().AddDate(0, 0, -days)); err != nil {
				v.s.logOnce("retention: gateway sessions: " + err.Error())
			}
		}
		select {
		case <-v.stop:
			return
		case <-t.C:
		}
	}
}

var (
	logOnceMu   sync.Mutex
	logOnceLast = map[string]time.Time{}
)

// logOnce logs a message at most once a minute.
func (s *Server) logOnce(msg string) {
	logOnceMu.Lock()
	defer logOnceMu.Unlock()
	if time.Since(logOnceLast[msg]) < time.Minute {
		return
	}
	if len(logOnceLast) > 1000 {
		logOnceLast = map[string]time.Time{}
	}
	logOnceLast[msg] = time.Now()
	log.Print(msg)
}
