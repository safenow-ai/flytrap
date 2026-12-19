package trap

import (
	"bytes"
	"crypto/subtle"
	"fmt"
	"html/template"
	"io/fs"
	"log"
	"net"
	"net/http"
	"sort"
	"strings"
	"time"

	"github.com/safenow-ai/flytrap/internal/alert"
	"github.com/safenow-ai/flytrap/internal/attrib"
	"github.com/safenow-ai/flytrap/internal/model"
	"github.com/safenow-ai/flytrap/internal/store"
	"github.com/safenow-ai/flytrap/internal/version"
	"github.com/safenow-ai/flytrap/web"
)

var tmplFuncs = template.FuncMap{
	"label": model.LabelText,
	"pct":   func(f float64) string { return fmt.Sprintf("%.0f%%", f*100) },
	"ago": func(t time.Time) string {
		d := time.Since(t)
		switch {
		case d < time.Minute:
			return fmt.Sprintf("%ds ago", int(d.Seconds()))
		case d < time.Hour:
			return fmt.Sprintf("%dm ago", int(d.Minutes()))
		case d < 48*time.Hour:
			return fmt.Sprintf("%dh ago", int(d.Hours()))
		}
		return t.Format("2006-01-02")
	},
	"ts":      func(t time.Time) string { return t.Format("2006-01-02 15:04:05 MST") },
	"tsShort": func(t time.Time) string { return t.Format("15:04:05.000") },
	"trunc": func(s string, n int) string {
		if len(s) <= n {
			return s
		}
		return s[:n] + "…"
	},
	"inc": func(i int) int { return i + 1 },
	// selfReport is visitor-supplied text; html/template escapes it like everything else.
	"selfReport": func(d map[string]any) string { return alert.SelfReportLine(attrib.FromDetail(d)) },
	"deref":      func(t *time.Time) time.Time { return *t },
}

var pages = map[string]*template.Template{}

func init() {
	for _, p := range []string{"index", "incident", "decoys", "health", "error"} {
		pages[p] = template.Must(template.New("").Funcs(tmplFuncs).ParseFS(web.FS, "templates/layout.html", "templates/"+p+".html"))
	}
	pages["partial_incidents"] = template.Must(template.New("").Funcs(tmplFuncs).ParseFS(web.FS, "templates/partial_incidents.html"))
}

func render(w http.ResponseWriter, code int, page string, data map[string]any) {
	var buf bytes.Buffer
	name := "layout"
	if strings.HasPrefix(page, "partial_") {
		name = page
	} else {
		data["Version"] = version.Version
	}
	if err := pages[page].ExecuteTemplate(&buf, name, data); err != nil {
		log.Printf("dashboard: %s: %v", page, err)
		http.Error(w, "template error", 500)
		return
	}
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.WriteHeader(code)
	_, _ = buf.WriteTo(w)
}

const sessionCookie = "flytrap_session"

// dashAuth lets loopback visitors in; anyone else needs the admin token (via /login?token=...).
func (s *Server) dashAuth(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		host, _, _ := net.SplitHostPort(r.RemoteAddr)
		if ip := net.ParseIP(host); ip != nil && ip.IsLoopback() {
			next.ServeHTTP(w, r)
			return
		}
		if c, err := r.Cookie(sessionCookie); err == nil && subtle.ConstantTimeCompare([]byte(c.Value), []byte(s.adminToken)) == 1 {
			next.ServeHTTP(w, r)
			return
		}
		render(w, http.StatusUnauthorized, "error", map[string]any{"Title": "Sign in", "Nav": "",
			"Message": "Open the login link printed by `flytrap up` (or /login?token=<admin token>)."})
	})
}

func (s *Server) dashboardRoutes(mux *http.ServeMux) {
	static, _ := fs.Sub(web.FS, "static")
	mux.Handle("GET /static/", http.StripPrefix("/static/", http.FileServerFS(static)))
	mux.HandleFunc("GET /login", func(w http.ResponseWriter, r *http.Request) {
		t := r.URL.Query().Get("token")
		if subtle.ConstantTimeCompare([]byte(t), []byte(s.adminToken)) != 1 {
			render(w, http.StatusUnauthorized, "error", map[string]any{"Title": "Sign in", "Nav": "", "Message": "Wrong token."})
			return
		}
		http.SetCookie(w, &http.Cookie{Name: sessionCookie, Value: t, Path: "/", HttpOnly: true, SameSite: http.SameSiteStrictMode})
		http.Redirect(w, r, "/", http.StatusSeeOther)
	})
	page := func(pattern string, h http.HandlerFunc) { mux.Handle(pattern, s.dashAuth(h)) }
	page("GET /{$}", func(w http.ResponseWriter, r *http.Request) {
		render(w, 200, "index", map[string]any{"Title": "Incidents", "Nav": "incidents"})
	})
	page("GET /partials/incidents", func(w http.ResponseWriter, r *http.Request) {
		in, _ := s.st.ListIncidents(200)
		render(w, 200, "partial_incidents", map[string]any{"Incidents": in})
	})
	page("GET /incidents/{id}", s.incidentPage)
	page("GET /decoys", s.decoysPage)
	page("GET /health", func(w http.ResponseWriter, r *http.Request) {
		render(w, 200, "health", map[string]any{"Title": "Health", "Nav": "health", "Status": s.BuildStatus()})
	})
	page("GET /events", s.sse)
}

// Step is one row of an incident's path.
type Step struct {
	Event model.Event
	Decoy *model.Decoy
	Gap   string
}

func (s *Server) incidentPage(w http.ResponseWriter, r *http.Request) {
	in, err := s.st.GetIncident(r.PathValue("id"))
	if err != nil {
		render(w, 404, "error", map[string]any{"Title": "Not found", "Nav": "incidents", "Message": "No such incident."})
		return
	}
	evs, _ := s.st.IncidentEvents(in.ID)
	a, _ := s.buildAlert(in.ID)
	cache := map[string]*model.Decoy{}
	var steps []Step
	for i, e := range evs {
		st := Step{Event: e}
		if e.DecoyID != "" {
			if d, ok := cache[e.DecoyID]; ok {
				st.Decoy = d
			} else if d, err := s.st.GetDecoy(e.DecoyID); err == nil {
				cache[e.DecoyID], st.Decoy = d, d
			}
		}
		if i > 0 {
			st.Gap = "+" + e.Time.Sub(evs[i-1].Time).Round(10*time.Millisecond).String()
		}
		steps = append(steps, st)
	}
	render(w, 200, "incident", map[string]any{"Title": a.Title(), "Nav": "incidents", "Incident": in, "Steps": steps, "FirstStep": a.FirstStep()})
}

// DecoyGroup is one place on the decoy map.
type DecoyGroup struct {
	Name   string
	Decoys []*model.Decoy
}

func (s *Server) decoysPage(w http.ResponseWriter, r *http.Request) {
	ds, _ := s.st.ListDecoys(store.DecoyFilter{Statuses: []string{model.StatusActive, model.StatusRemoved}})
	groups := map[string]*DecoyGroup{}
	for _, d := range ds {
		var name string
		switch {
		case d.Mode == "chain":
			name = "Handed out by the fake API and MCP decoy"
		case d.Mode == "ci":
			name = "CI variables"
		default:
			name = d.Host + ":" + d.Root
		}
		g := groups[name]
		if g == nil {
			g = &DecoyGroup{Name: name}
			groups[name] = g
		}
		g.Decoys = append(g.Decoys, d)
	}
	var out []*DecoyGroup
	for _, g := range groups {
		out = append(out, g)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Name < out[j].Name })
	render(w, 200, "decoys", map[string]any{"Title": "Decoys", "Nav": "decoys", "Groups": out})
}

func (s *Server) sse(w http.ResponseWriter, r *http.Request) {
	fl, ok := w.(http.Flusher)
	if !ok {
		http.Error(w, "streaming unsupported", 500)
		return
	}
	w.Header().Set("Content-Type", "text/event-stream")
	w.Header().Set("Cache-Control", "no-cache")
	w.Header().Set("Connection", "keep-alive")
	ch := s.hub.subscribe()
	defer s.hub.unsubscribe(ch)
	fmt.Fprint(w, ": connected\n\n")
	fl.Flush()
	ping := time.NewTicker(25 * time.Second)
	defer ping.Stop()
	for {
		select {
		case <-r.Context().Done():
			return
		case id, ok := <-ch:
			if !ok {
				return
			}
			fmt.Fprintf(w, "data: %s\n\n", id)
			fl.Flush()
		case <-ping.C:
			fmt.Fprint(w, ": ping\n\n")
			fl.Flush()
		}
	}
}
