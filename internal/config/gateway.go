package config

import (
	"fmt"
	"net"
	"net/url"
	"strings"
	"time"
)

// Gateway configures `flytrap gateway`, the reverse proxy that puts Flytrap in the traffic path.
// When Upstream or Routes is set, `flytrap up` runs the gateway too.
type Gateway struct {
	// Listen is the proxy address clients connect to.
	Listen string `yaml:"listen"`
	// Upstream is the app behind the gateway (the default route).
	Upstream string `yaml:"upstream"`
	// Routes send a Host to its own upstream; requests for other hosts go to Upstream.
	Routes []GatewayRoute `yaml:"routes"`
	// AdminListen serves /metrics, /healthz and /readyz for a standalone `flytrap gateway`. Under
	// `flytrap up` these are on the dashboard listener instead.
	AdminListen string `yaml:"admin_listen"`
	// Server is the trap server's admin URL a standalone gateway reports to (default: the
	// dashboard address, or $FLYTRAP_SERVER). Authenticated with the admin token.
	Server string `yaml:"server"`
	// ID names this gateway instance in the console (default: hostname).
	ID string `yaml:"id"`
	// TrustedProxies are the CIDRs (or IPs) whose X-Forwarded-For / X-Forwarded-Proto /
	// X-Forwarded-Host are believed. Anything else is replaced with what the gateway saw.
	TrustedProxies []string `yaml:"trusted_proxies"`
	// MaxBodyBytes caps request bodies (413 above it). 0 means the default (32 MiB); -1 disables.
	MaxBodyBytes int64 `yaml:"max_body_bytes"`
	Timeouts     struct {
		ReadHeader     Duration `yaml:"read_header"`     // client request headers
		Idle           Duration `yaml:"idle"`            // client keep-alive
		UpstreamDial   Duration `yaml:"upstream_dial"`   // connecting to the upstream
		UpstreamHeader Duration `yaml:"upstream_header"` // waiting for the upstream's response headers
	} `yaml:"timeouts"`
	// ClaimPaths are decoy routes Flytrap answers without asking the upstream first. Only list
	// paths your app does not serve.
	ClaimPaths  []string `yaml:"claim_paths"`
	Breadcrumbs struct {
		// Robots serves or extends robots.txt with Disallow lines for the decoy routes.
		Robots bool `yaml:"robots"`
		// HTML appends an HTML comment pointing at a decoy route to HTML responses. Off by
		// default: it changes response bodies (caches, CSP reports, integrity checks).
		HTML bool `yaml:"html"`
	} `yaml:"breadcrumbs"`
	// DisableDecoys turns off virtual decoy routes (rules still run).
	DisableDecoys bool `yaml:"disable_decoys"`
	// DecoyRoutes limits the virtual decoy routes to these patterns (default: all built-in routes,
	// see docs/gateway.md). Drop a route here if your app legitimately answers 404 under it.
	DecoyRoutes []string `yaml:"decoy_routes"`
	// TrapURL is the base URL planted in the gateway's decoys (default: the trap server's
	// trap.public_url). Credentials found in a gateway decoy lead there.
	TrapURL  string `yaml:"trap_url"`
	Sessions struct {
		Max int      `yaml:"max"` // sessions kept in memory (LRU)
		TTL Duration `yaml:"ttl"` // idle time before a session is forgotten
	} `yaml:"sessions"`
	// HealthPath, when set (e.g. /healthz), also answers health checks on the proxy port. Off by
	// default so the gateway never shadows an app path or reveals itself to visitors.
	HealthPath string `yaml:"health_path"`
	// FlagTTL is how long a session flagged by a session-phase rule keeps its action.
	FlagTTL Duration `yaml:"flag_ttl"`
}

// GatewayRoute maps a Host header to an upstream.
type GatewayRoute struct {
	Host     string `yaml:"host"`
	Upstream string `yaml:"upstream"`
}

// Configured reports whether a gateway section with an upstream is present.
func (g *Gateway) Configured() bool { return g.Upstream != "" || len(g.Routes) > 0 }

func defaultGateway(g *Gateway) {
	g.Listen = "0.0.0.0:8080"
	g.AdminListen = "127.0.0.1:9091"
	g.MaxBodyBytes = 32 << 20
	g.Timeouts.ReadHeader = Duration{10 * time.Second}
	g.Timeouts.Idle = Duration{120 * time.Second}
	g.Timeouts.UpstreamDial = Duration{5 * time.Second}
	g.Timeouts.UpstreamHeader = Duration{60 * time.Second}
	g.Breadcrumbs.Robots = true
	g.Sessions.Max = 100000
	g.Sessions.TTL = Duration{30 * time.Minute}
	g.FlagTTL = Duration{15 * time.Minute}
}

// Validate checks upstream URLs, routes and proxy CIDRs.
func (g *Gateway) Validate() error {
	check := func(what, u string) error {
		p, err := url.Parse(u)
		if err != nil || (p.Scheme != "http" && p.Scheme != "https") || p.Host == "" {
			return fmt.Errorf("gateway: %s %q must be an http(s) URL", what, u)
		}
		return nil
	}
	if g.Upstream != "" {
		if err := check("upstream", g.Upstream); err != nil {
			return err
		}
	}
	for _, r := range g.Routes {
		if r.Host == "" {
			return fmt.Errorf("gateway: a route needs a host")
		}
		if err := check("route "+r.Host+" upstream", r.Upstream); err != nil {
			return err
		}
	}
	for _, c := range g.TrustedProxies {
		if _, err := ParseCIDR(c); err != nil {
			return fmt.Errorf("gateway.trusted_proxies: %w", err)
		}
	}
	for _, p := range g.ClaimPaths {
		if !strings.HasPrefix(p, "/") {
			return fmt.Errorf("gateway.claim_paths: %q must start with /", p)
		}
	}
	if g.HealthPath != "" && !strings.HasPrefix(g.HealthPath, "/") {
		return fmt.Errorf("gateway.health_path: %q must start with /", g.HealthPath)
	}
	return nil
}

// ParseCIDR accepts a CIDR or a bare IP.
func ParseCIDR(c string) (*net.IPNet, error) {
	if !strings.Contains(c, "/") {
		if strings.Contains(c, ":") {
			c += "/128"
		} else {
			c += "/32"
		}
	}
	_, n, err := net.ParseCIDR(c)
	return n, err
}
