package lab

import (
	"context"
	"fmt"
	"net/http"
	"os"
	"path/filepath"
	"time"

	"github.com/NishantChandla/flytrap/internal/client"
	"github.com/NishantChandla/flytrap/internal/config"
	"github.com/NishantChandla/flytrap/internal/plant"
	"github.com/NishantChandla/flytrap/internal/store"
	"github.com/NishantChandla/flytrap/internal/token"
	"github.com/NishantChandla/flytrap/internal/trap"
)

// Range is a throwaway trap server plus a freshly planted lab, all in-process on loopback ports. The
// benchmark and the tests use one per run so runs never share incidents or decoys.
type Range struct {
	Server  *trap.Server
	Store   *store.Store
	Client  *client.Client
	Config  *config.Config
	Dir     string // the planted lab service
	TrapURL string
	PGAddr  string
	Planted int
	home    string
}

// RangeOptions tunes a range.
type RangeOptions struct {
	TarpitMin, TarpitMax time.Duration
	Mutate               func(*config.Config) // e.g. add alert channels in tests
	AWSKeys              []store.AWSKey       // canary keys to register before planting
}

// NewRange starts a trap server on loopback ports and plants the lab. Close it when done.
func NewRange(o RangeOptions) (*Range, error) {
	home, err := os.MkdirTemp("", "flytrap-range-")
	if err != nil {
		return nil, err
	}
	r := &Range{home: home}
	cfg := config.Default()
	cfg.Home = home
	cfg.Dashboard.Listen = "127.0.0.1:0"
	cfg.Trap.Listen = "127.0.0.1:0"
	cfg.Postgres.Listen = "127.0.0.1:0"
	cfg.Alerts.JSONLog = filepath.Join(home, "events.jsonl")
	if o.TarpitMax > 0 {
		cfg.Tarpit.MinDelay.Duration, cfg.Tarpit.MaxDelay.Duration = o.TarpitMin, o.TarpitMax
	}
	if o.Mutate != nil {
		o.Mutate(cfg)
	}
	st, err := store.Open(filepath.Join(home, "flytrap.db"))
	if err != nil {
		r.Close()
		return nil, err
	}
	r.Store, r.Config = st, cfg
	tok := token.Secret(24)
	srv, err := trap.New(cfg, st, tok)
	if err != nil {
		r.Close()
		return nil, err
	}
	if err := srv.Start(); err != nil {
		r.Close()
		return nil, err
	}
	r.Server = srv
	trapAddr, dashAddr, pgAddr := srv.Addrs()
	r.TrapURL, r.PGAddr = LoopbackURL(trapAddr), pgAddr
	r.Client = &client.Client{Base: "http://" + dashAddr, Token: tok, HTTP: newHTTP()}
	if len(o.AWSKeys) > 0 {
		if err := r.Client.AddAWSKeys(o.AWSKeys); err != nil {
			r.Close()
			return nil, err
		}
	}
	r.Dir = filepath.Join(home, "payments-api")
	if err := WriteTarget(r.Dir); err != nil {
		r.Close()
		return nil, err
	}
	packs, err := plant.LoadPacks()
	if err != nil {
		r.Close()
		return nil, err
	}
	opts := PlantOptions(r.Dir, r.TrapURL, pgAddr, "lab", packs)
	res, err := plant.Prepare(r.Client, opts, true)
	if err != nil {
		r.Close()
		return nil, err
	}
	if err := plant.Apply(r.Client, opts, res); err != nil {
		r.Close()
		return nil, err
	}
	r.Planted = len(res.Rendered)
	if r.Planted == 0 {
		r.Close()
		return nil, fmt.Errorf("no decoys planted in the lab")
	}
	return r, nil
}

// Close stops the server and deletes everything the range wrote.
func (r *Range) Close() {
	if r.Server != nil {
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		_ = r.Server.Shutdown(ctx)
		cancel()
	}
	if r.Store != nil {
		r.Store.Close()
	}
	if r.home != "" {
		os.RemoveAll(r.home)
	}
}

func newHTTP() *http.Client { return &http.Client{Timeout: 30 * time.Second} }
