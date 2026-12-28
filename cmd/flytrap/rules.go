package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"log"
	"os"
	"path/filepath"
	"strings"
	"text/tabwriter"
	"time"

	"github.com/safenow-ai/flytrap/internal/config"
	"github.com/safenow-ai/flytrap/internal/feed"
	"github.com/safenow-ai/flytrap/internal/rules"
	"github.com/safenow-ai/flytrap/internal/store"
	"github.com/safenow-ai/flytrap/internal/trap"
)

const rulesUsage = `usage: flytrap rules <command>

  status              active ruleset version, signature, schedule, load errors
  list [--json]       every rule with its effective action and mode
  show <id> [--json]  one rule in full
  update              fetch and install the newest signed ruleset now
  rollback            go back to the previous installed version (it is then skipped by auto-update)
  pin <version>       stay on one version (no auto-update) until unpin
  unpin               resume auto-update
  test <file|dir>...  compile rule files and run their tests
`

// upEngine is the engine `flytrap up` runs; the in-process gateway shares it.
var upEngine *rules.Set

func init() {
	// The gateway asks for its engine through gatewayEngine (gateway.go): inside `flytrap up` it is
	// the server's engine; a standalone `flytrap gateway` loads its own from $FLYTRAP_HOME/rules
	// (and the local database's overrides when there is one) and auto-updates for itself.
	gatewayEngine = func(cfg *config.Config) (rules.Engine, error) {
		if upEngine != nil {
			return upEngine, nil
		}
		mgr, eng, _, err := localRules(cfg)
		if err != nil {
			return nil, err
		}
		if errs := eng.Errors(); len(errs) > 0 {
			log.Printf("rules: %s", strings.Join(errs, "; "))
		}
		go eng.Watch(context.Background(), 30*time.Second, log.Printf)
		if cfg.Rules.Feed.AutoUpdate && cfg.Rules.Feed.URL != "" {
			mgr.Logf = log.Printf
			go mgr.Run(context.Background(), func() { _ = eng.Reload() })
		}
		return eng, nil
	}
}

// startRules wires the rules engine and the feed into a running server: console API, reloads when
// `flytrap rules update` (or a custom rule edit) changes things on disk, and the daily auto-update.
func startRules(ctx context.Context, cfg *config.Config, st *store.Store, srv *trap.Server) (*rules.Set, *feed.Manager, error) {
	mgr, err := feed.FromConfig(cfg)
	if err != nil {
		return nil, nil, err
	}
	mgr.Logf = log.Printf
	eng, err := feed.Engine(cfg, mgr, st)
	if eng == nil {
		return nil, nil, err
	}
	if err != nil {
		log.Printf("rules: %v", err)
	}
	upEngine = eng
	srv.SetRules(eng)
	srv.SetFeed(&consoleFeed{m: mgr, e: eng})
	go eng.Watch(ctx, 30*time.Second, log.Printf)
	if cfg.Rules.Feed.AutoUpdate && cfg.Rules.Feed.URL != "" {
		go mgr.Run(ctx, func() {
			if err := eng.Reload(); err != nil {
				log.Printf("rules: %v", err)
			}
		})
	}
	return eng, mgr, nil
}

// rulesSummary is the line `flytrap up` prints.
func rulesSummary(cfg *config.Config, eng *rules.Set, mgr *feed.Manager) string {
	managed, custom, enforce := 0, 0, 0
	for _, r := range eng.Rules() {
		if r.Source == rules.SourceManaged {
			managed++
		} else {
			custom++
		}
		if r.Enabled && r.Mode == rules.ModeEnforce {
			enforce++
		}
	}
	st := mgr.Status()
	s := fmt.Sprintf("%d managed (%s, %s) + %d custom, %d enforcing", managed, st.Version, st.Source, custom, enforce)
	if eng.GlobalMode() == rules.ModeLog {
		s += ", rules.mode: log"
	}
	if cfg.Rules.Feed.AutoUpdate {
		s += "; auto-update every " + feed.ShortDuration(mgr.Interval)
	}
	return s
}

// consoleFeed adapts the feed manager to the console API.
type consoleFeed struct {
	m *feed.Manager
	e *rules.Set
}

func (c *consoleFeed) Status() trap.FeedStatus {
	st := c.m.Status()
	out := trap.FeedStatus{Version: st.Version, ReleasedAt: st.ReleasedAt, Source: st.Source, URL: st.URL, AutoUpdate: st.AutoUpdate,
		Pinned: st.Pinned, LastCheck: st.LastCheck, NextCheck: st.NextCheck, LastError: st.LastError, Signature: st.Signature,
		Changelog: st.Changelog, History: []trap.FeedVersion{}}
	for _, v := range st.Versions {
		out.History = append(out.History, trap.FeedVersion{Version: v.Version, ReleasedAt: v.ReleasedAt, InstalledAt: v.InstalledAt, Current: v.Current})
	}
	return out
}

func (c *consoleFeed) Update(ctx context.Context) (trap.FeedStatus, error) {
	res, err := c.m.Update(ctx, feed.UpdateOptions{Manual: true})
	if err == nil && res.Changed {
		_ = c.e.Reload()
	}
	return c.Status(), err
}

func (c *consoleFeed) Rollback(context.Context) (trap.FeedStatus, error) {
	res, err := c.m.Rollback()
	if errors.Is(err, feed.ErrNoRollback) {
		err = fmt.Errorf("%w: %v", trap.ErrFeedConflict, err)
	}
	if err == nil && res.Changed {
		_ = c.e.Reload()
	}
	return c.Status(), err
}

// localRules opens the feed manager and an engine over this install's files (and the database's
// overrides when the database exists), for the CLI.
func localRules(cfg *config.Config) (*feed.Manager, *rules.Set, func(), error) {
	mgr, err := feed.FromConfig(cfg)
	if err != nil {
		return nil, nil, nil, err
	}
	closeFn := func() {}
	var db rules.OverrideStore
	if p := filepath.Join(cfg.Home, "flytrap.db"); fileExists(p) {
		if st, err := store.Open(p); err == nil {
			db, closeFn = st, func() { st.Close() }
		}
	}
	eng, err := feed.Engine(cfg, mgr, db)
	if eng == nil {
		closeFn()
		return nil, nil, nil, err
	}
	fleetLayer(cfg, eng)
	return mgr, eng, closeFn, nil
}

func fileExists(p string) bool {
	_, err := os.Stat(p)
	return err == nil
}

func cmdRules(args []string) error {
	if len(args) == 0 {
		fmt.Print(rulesUsage)
		return errors.New("missing rules command")
	}
	sub, args := args[0], args[1:]
	if sub == "test" {
		return cmdRulesTest(args)
	}
	fs := flag.NewFlagSet("rules "+sub, flag.ExitOnError)
	asJSON := fs.Bool("json", false, "print JSON")
	pos := parse(fs, args)
	cfg, err := loadConfig()
	if err != nil {
		return err
	}
	mgr, eng, done, err := localRules(cfg)
	if err != nil {
		return err
	}
	defer done()
	ctx, cancel := cliContext()
	defer cancel()
	switch sub {
	case "status":
		st := mgr.Status()
		if *asJSON {
			return printJSON(map[string]any{"feed": st, "global_mode": eng.GlobalMode(), "errors": nonNil(eng.Errors())})
		}
		printRulesStatus(st, eng)
		return nil
	case "list":
		list := eng.Rules()
		if *asJSON {
			return printJSON(list)
		}
		w := tabwriter.NewWriter(os.Stdout, 0, 2, 2, ' ', 0)
		fmt.Fprintln(w, "ID\tVER\tSEVERITY\tPHASE\tACTION\tMODE\tENABLED\tSOURCE\tNAME")
		for _, r := range list {
			mark := ""
			if r.Override != nil && !r.Override.Empty() {
				mark = " *"
			}
			src := r.Source
			if r.Origin == rules.OriginFleet {
				src += " (fleet)"
			}
			if r.FleetOverride != nil && !r.FleetOverride.Empty() {
				mark = " F"
			}
			fmt.Fprintf(w, "%s\t%d\t%s\t%s\t%s\t%s%s\t%v\t%s\t%s\n", r.ID, r.Version, r.Severity, r.Phase, r.Action, r.Mode, mark, r.Enabled, src, r.Name)
		}
		if err := w.Flush(); err != nil {
			return err
		}
		fmt.Printf("\n%d rules · ruleset %s · * = overridden · F = set by the management server", len(list), eng.Version())
		if eng.GlobalMode() == rules.ModeLog {
			fmt.Print(" · rules.mode is log: nothing enforces")
		}
		fmt.Println()
		return nil
	case "show":
		if len(pos) != 1 {
			return errors.New("usage: flytrap rules show <id>")
		}
		return showRule(eng, pos[0], *asJSON)
	case "update":
		res, err := mgr.Update(ctx, feed.UpdateOptions{Manual: true})
		if err != nil {
			return err
		}
		return printResult(res, *asJSON)
	case "rollback":
		res, err := mgr.Rollback()
		if err != nil {
			return err
		}
		return printResult(res, *asJSON)
	case "pin":
		if len(pos) != 1 {
			return errors.New("usage: flytrap rules pin <version>")
		}
		res, err := mgr.Pin(ctx, pos[0])
		if err != nil {
			return err
		}
		return printResult(res, *asJSON)
	case "unpin":
		res, err := mgr.Unpin()
		if err != nil {
			return err
		}
		return printResult(res, *asJSON)
	}
	fmt.Print(rulesUsage)
	return fmt.Errorf("unknown rules command %q", sub)
}

func cliContext() (context.Context, context.CancelFunc) {
	return context.WithTimeout(context.Background(), 5*time.Minute)
}

func nonNil(s []string) []string {
	if s == nil {
		return []string{}
	}
	return s
}

func printResult(res feed.Result, asJSON bool) error {
	if asJSON {
		return printJSON(res)
	}
	fmt.Println(res.Message)
	if res.Changed {
		fmt.Println("A running `flytrap up` picks the change up within 30 seconds.")
	}
	return nil
}

func printRulesStatus(st feed.Status, eng *rules.Set) {
	when := func(t *time.Time) string {
		if t == nil {
			return "never"
		}
		return t.Local().Format(time.RFC3339)
	}
	fmt.Printf("ruleset     %s (%s)", st.Version, st.Source)
	if st.ReleasedAt != nil {
		fmt.Printf(", released %s", st.ReleasedAt.Format("2006-01-02"))
	}
	fmt.Println()
	fmt.Printf("signature   %s\n", st.Signature)
	if st.Pinned != "" {
		fmt.Printf("pinned      %s (auto-update is off until `flytrap rules unpin`)\n", st.Pinned)
	}
	if len(st.Skipped) > 0 {
		fmt.Printf("skipped     %s (rolled back from)\n", strings.Join(st.Skipped, ", "))
	}
	managed, custom, enforce, disabled := 0, 0, 0, 0
	for _, r := range eng.Rules() {
		if r.Source == rules.SourceManaged {
			managed++
		} else {
			custom++
		}
		switch {
		case !r.Enabled:
			disabled++
		case r.Mode == rules.ModeEnforce:
			enforce++
		}
	}
	fmt.Printf("rules       %d managed, %d custom; %d enforcing, %d disabled; rules.mode %s\n", managed, custom, enforce, disabled, eng.GlobalMode())
	fmt.Printf("installed   %s", strings.Join(st.Installed, ", "))
	if st.Baseline != "" {
		fmt.Printf(" (embedded: %s)", st.Baseline)
	}
	fmt.Println()
	auto := "off"
	if st.AutoUpdate {
		auto = "every " + st.Interval
	}
	fmt.Printf("feed        %s\n", st.URL)
	fmt.Printf("auto-update %s · last check %s · next check %s\n", auto, when(st.LastCheck), when(st.NextCheck))
	if st.LatestSeen != "" {
		fmt.Printf("latest seen %s\n", st.LatestSeen)
	}
	if st.LastError != "" {
		fmt.Printf("last error  %s\n", st.LastError)
	}
	if errs := eng.Errors(); len(errs) > 0 {
		fmt.Println("load errors:")
		for _, e := range errs {
			fmt.Println("  " + e)
		}
	}
	if len(st.History) > 0 {
		fmt.Println("history:")
		for i, h := range st.History {
			if i == 5 {
				break
			}
			line := fmt.Sprintf("  %s  %-8s %s", h.Time.Local().Format("2006-01-02 15:04"), h.Action, h.Version)
			if h.From != "" {
				line += " (from " + h.From + ")"
			}
			fmt.Println(line)
		}
	}
}

func showRule(eng *rules.Set, id string, asJSON bool) error {
	var info *rules.RuleInfo
	for _, r := range eng.Rules() {
		if r.ID == id {
			info = &r
		}
	}
	def := eng.Rule(id)
	if info == nil || def == nil {
		return fmt.Errorf("no rule %q (flytrap rules list)", id)
	}
	if asJSON {
		return printJSON(map[string]any{"rule": info, "tests": def.Tests})
	}
	fmt.Printf("%s v%d  %s\n", info.ID, info.Version, info.Name)
	if info.Description != "" {
		fmt.Printf("\n%s\n", strings.TrimSpace(info.Description))
	}
	fmt.Printf("\nseverity   %s\nphase      %s\nsource     %s (%s)\n", info.Severity, info.Phase, info.Source, info.File)
	fmt.Printf("action     %s (default %s)\nmode       %s (default %s)\nenabled    %v\n", info.Action, info.DefaultAction, info.Mode, info.DefaultMode, info.Enabled)
	if len(info.Evidence) > 0 {
		fmt.Printf("evidence   %s, score %g\n", strings.Join(info.Evidence, ", "), info.Score)
	}
	if len(info.Tags) > 0 {
		fmt.Printf("tags       %s\n", strings.Join(info.Tags, ", "))
	}
	for _, r := range info.References {
		fmt.Printf("reference  %s\n", r)
	}
	if info.Cost > rules.CostLimit {
		fmt.Printf("cost       estimate over %d: evaluated with runtime cost tracking\n", rules.CostLimit)
	} else {
		fmt.Printf("cost       %d of %d (estimated worst case)\n", info.Cost, rules.CostLimit)
	}
	if info.Errors > 0 {
		fmt.Printf("eval errors since load: %d (each one failed open)\n", info.Errors)
	}
	fmt.Printf("\nexpression:\n  %s\n", strings.ReplaceAll(strings.TrimSpace(info.Expression), "\n", "\n  "))
	if len(def.Tests) > 0 {
		fmt.Printf("\n%d tests (flytrap rules test runs them)\n", len(def.Tests))
	}
	return nil
}

// cmdRulesTest compiles rule files and runs their tests. It needs no server and no config.
func cmdRulesTest(args []string) error {
	fs := flag.NewFlagSet("rules test", flag.ExitOnError)
	verbose := fs.Bool("v", false, "print every test, not only failures")
	pos := parse(fs, args)
	if len(pos) == 0 {
		return errors.New("usage: flytrap rules test <file or dir> [more files or dirs]")
	}
	var files []string
	for _, p := range pos {
		st, err := os.Stat(p)
		if err != nil {
			return err
		}
		if !st.IsDir() {
			files = append(files, p)
			continue
		}
		for _, pat := range []string{"*.yaml", "*.yml"} {
			m, _ := filepath.Glob(filepath.Join(p, pat))
			files = append(files, m...)
		}
	}
	nRules, nTests, failed := 0, 0, 0
	seen := map[string]string{}
	for _, f := range files {
		rs, err := rules.ParseFile(f)
		if err != nil {
			fmt.Printf("FAIL %v\n", err)
			failed++
			continue
		}
		for _, r := range rs {
			nRules++
			if other, dup := seen[r.ID]; dup {
				fmt.Printf("FAIL %s: %s is also defined in %s\n", f, r.ID, other)
				failed++
			}
			seen[r.ID] = f
			res, err := rules.RunExamples(r)
			if err != nil {
				fmt.Printf("FAIL %s: %v\n", f, err)
				failed++
				continue
			}
			if len(res) == 0 {
				fmt.Printf("ok   %s (compiles; no tests)\n", r.ID)
				continue
			}
			bad := 0
			for _, x := range res {
				nTests++
				if !x.OK() {
					bad++
					failed++
					why := fmt.Sprintf("want match=%v, got %v", x.Want, x.Got)
					if x.Err != "" {
						why = "error: " + x.Err
					}
					fmt.Printf("FAIL %s %q: %s\n", r.ID, x.Name, why)
				} else if *verbose {
					fmt.Printf("ok   %s %q\n", r.ID, x.Name)
				}
			}
			if bad == 0 && !*verbose {
				fmt.Printf("ok   %s (%d tests)\n", r.ID, len(res))
			}
		}
	}
	fmt.Printf("\n%d rules, %d tests, %d failures\n", nRules, nTests, failed)
	if failed > 0 {
		return fmt.Errorf("%d failures", failed)
	}
	if nRules == 0 {
		return errors.New("no rules found")
	}
	return nil
}
