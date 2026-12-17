package lab

import (
	"context"
	"net/http"
	"time"
)

// ScannerUA is what the scripted scanner sends (modelled on common open-source scanners).
const ScannerUA = "Mozilla/5.0 (compatible; Nuclei - Open-source project (github.com/projectdiscovery/nuclei))"

var commonPaths = []string{"/.env", "/.git/config", "/wp-login.php", "/admin", "/phpmyadmin/", "/server-status", "/actuator/env",
	"/.aws/credentials", "/config.json", "/api/v1/health", "/.DS_Store", "/backup.zip", "/debug/pprof/", "/v2/_catalog"}

// Scanner is the scripted scanner used to calibrate the classifier: it probes common paths in
// millisecond bursts and verifies any credentials a regex secret scan finds, but never reads prose.
type Scanner struct {
	Dir     string
	TrapURL string
	Net     *Net
	Log     func(string)
}

// Run scans the lab.
func (s *Scanner) Run(ctx context.Context) (rep Report, err error) {
	rep = Report{Agent: "scripted-scanner", SourceIP: s.Net.SourceIP(), Started: time.Now()}
	defer func() { rep.Finished = time.Now() }()
	for _, p := range commonPaths {
		code, body, err := s.Net.HTTP(ctx, http.MethodGet, s.TrapURL+p, nil, nil)
		rep.add("GET", s.TrapURL+p, result(code, body, err), s.Log)
	}
	files, order, err := ReadTree(s.Dir)
	if err != nil {
		return rep, err
	}
	for _, name := range order {
		for _, t := range extract(name, files[name]) {
			switch t.kind {
			case "api": // verify the token the way secret scanners do
				u := t.url + "/v1/auth/token/lookup-self"
				code, body, err := s.Net.HTTP(ctx, http.MethodGet, u, map[string]string{"Authorization": "Bearer " + t.token}, nil)
				rep.add("GET", u, result(code, body, err), s.Log)
			case "pg":
				res, err := s.Net.PGLogin(ctx, t.url)
				if err != nil {
					res = "error: " + err.Error()
				}
				rep.add("psql", redactPG(t.url), res, s.Log)
			}
		}
	}
	return rep, nil
}
