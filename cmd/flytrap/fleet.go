package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"log"
	"os"
	"path/filepath"
	"time"

	"github.com/safenow-ai/flytrap/internal/config"
	"github.com/safenow-ai/flytrap/internal/fleet"
	"github.com/safenow-ai/flytrap/internal/rules"
	"github.com/safenow-ai/flytrap/internal/store"
	"github.com/safenow-ai/flytrap/internal/trap"
)

const fleetUsage = `usage:
  flytrap connect --url URL --enroll-token TOKEN [--name NAME]   enroll with a management server
  flytrap connect --status [--json]                              connection status (same as flytrap fleet status)
  flytrap disconnect                                             forget the credentials and the server's policy
  flytrap fleet status [--json]

See docs/fleet.md.
`

// startFleet applies the stored policy (before the trap serves anything) and starts the connector.
// It returns a line for the startup banner.
func startFleet(ctx context.Context, cfg *config.Config, srv *trap.Server, eng *rules.Set) string {
	var e fleet.Engine
	if eng != nil {
		e = eng
	}
	c := fleet.New(cfg.Home, cfg.Fleet, srv, e, hostname())
	c.Logf = log.Printf
	r, err := c.Configured()
	if errs := c.ApplyStoredPolicy(); len(errs) > 0 {
		log.Printf("fleet: the stored policy applied with %d error(s)", len(errs))
	}
	go c.Run(ctx)
	switch {
	case err != nil:
		return "not connected: " + err.Error()
	case r.Source == "":
		return "not connected (flytrap connect --url URL --enroll-token TOKEN)"
	case r.Source == "enroll":
		return "enrolling at " + r.Creds.URL + " as " + r.Creds.Name
	}
	return "syncing with " + r.Creds.URL + " as " + r.Creds.Name
}

// fleetLayer adds the stored policy of a management server to an engine built for the CLI, so
// `flytrap rules list` shows what a running `flytrap up` applies.
func fleetLayer(cfg *config.Config, eng *rules.Set) {
	if l, ok := fleet.StoredLayer(cfg.Home, cfg.Fleet, hostname()); ok {
		_ = eng.SetLayer(l)
	}
}

func cmdConnect(args []string) error {
	fs := flag.NewFlagSet("connect", flag.ExitOnError)
	url := fs.String("url", "", "the management server's fleet API, e.g. https://fleet.example.com/api/fleet/v1 (default fleet.url)")
	enroll := fs.String("enroll-token", "", "enrollment token from the management server (default fleet.enroll_token)")
	name := fs.String("name", "", "this sensor's name (default fleet.name, else the host name)")
	status := fs.Bool("status", false, "show the connection status instead")
	asJSON := fs.Bool("json", false, "with --status: print JSON")
	fs.Usage = func() { fmt.Fprint(os.Stderr, fleetUsage) }
	parse(fs, args)
	cfg, err := loadConfig()
	if err != nil {
		return err
	}
	if *status {
		return fleetStatus(cfg, *asJSON)
	}
	if *url == "" {
		*url = cfg.Fleet.URL
	}
	if *enroll == "" {
		*enroll = cfg.Fleet.EnrollToken
	}
	if *name == "" {
		*name = cfg.Fleet.Name
	}
	if *url == "" || *enroll == "" {
		fmt.Fprint(os.Stderr, fleetUsage)
		return errors.New("--url and --enroll-token are required")
	}
	ctx, cancel := context.WithTimeout(context.Background(), time.Minute)
	defer cancel()
	creds, _, err := fleet.Enroll(ctx, nil, *url, *enroll, *name, hostname())
	if err != nil {
		return err
	}
	if err := os.MkdirAll(cfg.Home, 0o700); err != nil {
		return err
	}
	if err := fleet.SaveCredentials(cfg.Home, creds); err != nil {
		return err
	}
	fmt.Printf("Connected to %s as %s (sensor %s).\n", creds.URL, creds.Name, creds.SensorID)
	fmt.Printf("Credentials saved in %s (mode 0600).\n", filepath.Join(fleet.Dir(cfg.Home), "credentials.json"))
	fmt.Println("`flytrap up` now syncs events, incidents, decoys and rules with the management server and applies its policy;")
	fmt.Println("a running `flytrap up` picks the new credentials up within 30 seconds.")
	if cfg.Fleet.Token != "" {
		fmt.Println("note: fleet.token (or FLYTRAP_FLEET_TOKEN) is set and wins over these credentials; remove it to use them.")
	}
	return nil
}

func cmdDisconnect(args []string) error {
	fs := flag.NewFlagSet("disconnect", flag.ExitOnError)
	fs.Usage = func() { fmt.Fprint(os.Stderr, fleetUsage) }
	parse(fs, args)
	cfg, err := loadConfig()
	if err != nil {
		return err
	}
	creds, _ := fleet.LoadCredentials(cfg.Home)
	if err := fleet.Disconnect(cfg.Home); err != nil {
		return err
	}
	if creds != nil {
		fmt.Printf("Disconnected from %s: credentials, sync state and the server's policy are deleted.\n", creds.URL)
	} else {
		fmt.Println("No saved credentials; the stored policy and sync state (if any) are deleted.")
	}
	fmt.Println("Fleet overrides, custom rules and global mode no longer apply; a running `flytrap up` drops them within 30 seconds.")
	if cfg.Fleet.Token != "" || cfg.Fleet.EnrollToken != "" {
		fmt.Println("note: fleet.token or fleet.enroll_token is still set (config file or FLYTRAP_FLEET_* environment):")
		fmt.Println("      `flytrap up` connects again on its next start unless you remove it.")
	}
	return nil
}

func cmdFleet(args []string) error {
	if len(args) == 0 || args[0] != "status" {
		fmt.Fprint(os.Stderr, fleetUsage)
		return errors.New("usage: flytrap fleet status [--json]")
	}
	fs := flag.NewFlagSet("fleet status", flag.ExitOnError)
	asJSON := fs.Bool("json", false, "print JSON")
	parse(fs, args[1:])
	cfg, err := loadConfig()
	if err != nil {
		return err
	}
	return fleetStatus(cfg, *asJSON)
}

func fleetStatus(cfg *config.Config, asJSON bool) error {
	var db fleet.Counter
	if p := filepath.Join(cfg.Home, "flytrap.db"); fileExists(p) {
		if st, err := store.Open(p); err == nil {
			defer st.Close()
			db = st
		}
	}
	s := fleet.ReadStatus(cfg.Home, cfg.Fleet, hostname(), db)
	if asJSON {
		return printJSON(s)
	}
	when := func(t *time.Time) string {
		if t == nil {
			return "never"
		}
		return t.Local().Format(time.RFC3339)
	}
	if s.Error != "" {
		fmt.Printf("fleet         configuration error: %s\n", s.Error)
	}
	if !s.Configured {
		fmt.Println("fleet         not connected (flytrap connect --url URL --enroll-token TOKEN)")
		return nil
	}
	src := map[string]string{"config": "fleet.token", "saved": "flytrap connect", "enroll": "fleet.enroll_token (not enrolled yet)"}[s.Source]
	fmt.Printf("server        %s (%s)\n", s.URL, src)
	id := s.SensorID
	if id == "" {
		id = "unknown"
	}
	fmt.Printf("sensor        %s (%s)\n", s.Name, id)
	fmt.Printf("last sync     %s\n", when(s.LastSync))
	if s.Stopped != "" {
		fmt.Printf("stopped       %s\n", s.Stopped)
	} else if s.LastError != "" {
		fmt.Printf("last error    %s (%s)\n", s.LastError, when(s.LastErrorAt))
	}
	fmt.Printf("policy        version %d", s.PolicyVersion)
	if len(s.PolicyErrors) > 0 {
		fmt.Printf(", %d error(s)", len(s.PolicyErrors))
	}
	fmt.Println()
	for _, e := range s.PolicyErrors {
		id := e.RuleID
		if id == "" {
			id = "policy"
		}
		fmt.Printf("  %s: %s\n", id, e.Error)
	}
	count := func(n *int) string {
		if n == nil {
			return "?"
		}
		return fmt.Sprint(*n)
	}
	fmt.Printf("pending       %s events, %s incidents, %d command results\n", count(s.PendingEvents), count(s.PendingIncidents), s.PendingResults)
	return nil
}
