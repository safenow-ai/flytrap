package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"log"
	"net/http"
	"os"
	"os/signal"
	"path/filepath"
	"strings"
	"sync"
	"syscall"
	"time"

	"github.com/safenow-ai/flytrap/internal/client"
	"github.com/safenow-ai/flytrap/internal/config"
	"github.com/safenow-ai/flytrap/internal/feed"
	"github.com/safenow-ai/flytrap/internal/gateway"
	"github.com/safenow-ai/flytrap/internal/lab"
	"github.com/safenow-ai/flytrap/internal/rules"
	"github.com/safenow-ai/flytrap/internal/trap"
	"github.com/safenow-ai/flytrap/internal/version"
)

// gatewayEngine returns the rules engine for the gateway inside `flytrap up` (the server's own), or
// nil (decoy routes only, no rules). It is a variable so the rules engine can be wired in one place.
var gatewayEngine = func(cfg *config.Config) (rules.Engine, error) { return nil, nil }

func gatewayOptions(cfg *config.Config, cl *client.Client, eng rules.Engine, mode string) gateway.Options {
	return gateway.Options{Config: cfg.Gateway, TarpitMin: cfg.Tarpit.MinDelay.Duration, TarpitMax: cfg.Tarpit.MaxDelay.Duration,
		TarpitMaxConcurrent: cfg.Tarpit.MaxConcurrent, Engine: eng, Backend: gateway.ClientBackend{C: cl}, Mode: mode}
}

// remoteEngine is a standalone gateway's rules engine: the managed rules (the embedded bundle, kept
// up to date from the feed like `flytrap up` does), custom rules from $FLYTRAP_HOME/rules/custom,
// and from the trap server its custom rules (GET /api/v1/rules/custom: its custom rules directory
// and a management server's rules; the gateway's own win on an ID clash), global mode and overrides
// (config, console and management server), re-read every 30 s so a change made in the console
// reaches every gateway.
func remoteEngine(ctx context.Context, cfg *config.Config, cl *client.Client) (rules.Engine, error) {
	mgr, err := feed.FromConfig(cfg)
	if err != nil {
		return nil, err
	}
	var mu sync.Mutex
	last := time.Time{}
	logf := func(format string, args ...any) {
		mu.Lock()
		defer mu.Unlock()
		if time.Since(last) > time.Minute {
			last = time.Now()
			log.Printf(format, args...)
		}
	}
	eng, err := feed.Engine(cfg, mgr, &gateway.RemoteOverrides{C: cl, Logf: logf})
	if eng == nil {
		return nil, err
	}
	if err != nil {
		log.Printf("rules: %v", err)
	}
	// The trap server's custom rules (including a management server's) and global mode.
	rr := &gateway.RemoteRules{C: cl, Logf: logf, Log: log.Printf}
	rr.Refresh(eng)
	go eng.Watch(ctx, 30*time.Second, log.Printf)
	go func() {
		t := time.NewTicker(30 * time.Second)
		defer t.Stop()
		for {
			select {
			case <-ctx.Done():
				return
			case <-t.C:
				rr.Refresh(eng)
			}
		}
	}()
	if cfg.Rules.Feed.AutoUpdate && cfg.Rules.Feed.URL != "" {
		mgr.Logf = log.Printf
		go mgr.Run(ctx, func() { _ = eng.Reload() })
	}
	return eng, nil
}

// startGateway runs the gateway inside `flytrap up` when the config has a gateway section. It
// reports to this server over the loopback admin listener and adds its metrics to /metrics there.
func startGateway(cfg *config.Config, srv *trap.Server, tok string) (*gateway.Gateway, error) {
	if !cfg.Gateway.Configured() {
		return nil, nil
	}
	_, dashAddr, _ := srv.Addrs()
	cl := &client.Client{Base: lab.LoopbackURL(dashAddr), Token: tok, HTTP: &http.Client{Timeout: 30 * time.Second}}
	eng, err := gatewayEngine(cfg)
	if err != nil {
		return nil, fmt.Errorf("rules: %w", err)
	}
	o := gatewayOptions(cfg, cl, eng, "in-process")
	o.Config.AdminListen = "" // metrics and health are on the dashboard listener
	o.TarpitSlot = srv.TarpitSlot
	gw, err := gateway.New(o)
	if err != nil {
		return nil, err
	}
	if err := gw.Start(); err != nil {
		return nil, err
	}
	srv.Metrics().Also(gw.WriteMetrics)
	return gw, nil
}

func cmdGateway(args []string) error {
	fs := flag.NewFlagSet("gateway", flag.ExitOnError)
	upstream := fs.String("upstream", "", "the app's URL, e.g. http://127.0.0.1:3000 (overrides gateway.upstream)")
	listen := fs.String("listen", "", "proxy address (overrides gateway.listen, default 0.0.0.0:8080)")
	adminListen := fs.String("admin-listen", "", "metrics and health address (overrides gateway.admin_listen, default 127.0.0.1:9091; off disables)")
	server := fs.String("server", "", "trap server admin URL to report to (default gateway.server, $FLYTRAP_SERVER or the dashboard address)")
	noDecoys := fs.Bool("no-decoys", false, "don't serve virtual decoy routes (rules still run)")
	parse(fs, args)
	cfg, err := loadConfig()
	if err != nil {
		return err
	}
	g := &cfg.Gateway
	if *upstream != "" {
		g.Upstream = *upstream
	}
	if *listen != "" {
		g.Listen = *listen
	}
	switch *adminListen {
	case "":
	case "off":
		g.AdminListen = ""
	default:
		g.AdminListen = *adminListen
	}
	if *noDecoys {
		g.DisableDecoys = true
	}
	if !g.Configured() {
		return errors.New("usage: flytrap gateway --upstream http://127.0.0.1:3000 [--listen :8080] (or a gateway: section in the config)")
	}
	base := *server
	if base == "" {
		base = g.Server
	}
	if base == "" {
		base = cfg.ServerURL()
	}
	tok := os.Getenv("FLYTRAP_TOKEN")
	if tok == "" {
		b, err := os.ReadFile(filepath.Join(cfg.Home, "admin.token"))
		if err != nil {
			return fmt.Errorf("the gateway reports to the trap server with its admin token: set FLYTRAP_TOKEN or put it in %s",
				filepath.Join(cfg.Home, "admin.token"))
		}
		tok = strings.TrimSpace(string(b))
	}
	cl := &client.Client{Base: strings.TrimRight(base, "/"), Token: tok, HTTP: &http.Client{Timeout: 30 * time.Second}}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	eng, err := remoteEngine(ctx, cfg, cl)
	if err != nil {
		// Fail open: proxy with decoy routes only rather than not at all.
		log.Printf("rules: %v (running without rules)", err)
		eng = nil
	}
	o := gatewayOptions(cfg, cl, eng, "remote")
	gw, err := gateway.New(o)
	if err != nil {
		return err
	}
	if err := gw.Start(); err != nil {
		return err
	}
	fmt.Printf("flytrap gateway %s is up (%s)\n", version.Version, gw.ID())
	fmt.Printf("  listen      %s\n", gw.Addr())
	if g.Upstream != "" {
		fmt.Printf("  upstream    %s\n", g.Upstream)
	}
	for _, r := range g.Routes {
		fmt.Printf("  route       %s -> %s\n", r.Host, r.Upstream)
	}
	if a := gw.AdminAddr(); a != "" {
		fmt.Printf("  metrics     http://%s/metrics\n", a)
	}
	fmt.Printf("  reports to  %s\n", cl.Base)
	if o.Engine == nil {
		fmt.Println("  rules       none loaded (decoy routes only)")
	} else {
		fmt.Printf("  rules       %d loaded (custom rules, global mode and overrides from the trap server)\n", len(o.Engine.Rules()))
	}
	sig := make(chan os.Signal, 1)
	signal.Notify(sig, os.Interrupt, syscall.SIGTERM)
	<-sig
	fmt.Println("\nshutting down")
	sctx, scancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer scancel()
	return gw.Shutdown(sctx)
}
