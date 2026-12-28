// Command flytrap plants decoys, runs the trap server and labels whoever touches them.
package main

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"os/exec"
	"os/signal"
	"path/filepath"
	"runtime"
	"sort"
	"strings"
	"syscall"
	"text/tabwriter"
	"time"

	awscanary "github.com/safenow-ai/flytrap/deploy/terraform/aws-canary"
	"github.com/safenow-ai/flytrap/internal/alert"
	"github.com/safenow-ai/flytrap/internal/attrib"
	"github.com/safenow-ai/flytrap/internal/client"
	"github.com/safenow-ai/flytrap/internal/config"
	"github.com/safenow-ai/flytrap/internal/lab"
	"github.com/safenow-ai/flytrap/internal/llm"
	"github.com/safenow-ai/flytrap/internal/model"
	"github.com/safenow-ai/flytrap/internal/plant"
	"github.com/safenow-ai/flytrap/internal/store"
	"github.com/safenow-ai/flytrap/internal/tailor"
	"github.com/safenow-ai/flytrap/internal/trap"
	"github.com/safenow-ai/flytrap/internal/version"
	"github.com/safenow-ai/flytrap/internal/watch"
)

const usage = `flytrap: a tripwire for AI hacking agents. Passive only: detect, delay, misdirect.

Usage:
  flytrap up                         run the trap server + console (http://localhost:7070)
  flytrap gateway --upstream URL     reverse proxy in front of an app: decoy routes, rules, actions
  flytrap test                       fire a test trip through every alert channel
  flytrap plant <dir>                dry run: list every decoy and where it would go
  flytrap plant <dir> --apply        plant them (asks for confirmation)
  flytrap remove <dir> | --all       remove decoys listed in the manifest
  flytrap status                     decoys, health, last trip
  flytrap incidents                  recent incidents and verdicts
  flytrap decoys                     the manifest (every planted decoy)
  flytrap watch [path...]            Linux: alert when a decoy file Flytrap created is opened
  flytrap packs                      available decoy packs
  flytrap allowlist --format F       scanner allowlist: gitleaks | trufflehog | json | values
  flytrap aws init                   Terraform for an isolated AWS canary account
  flytrap aws register               register canary keys from terraform output
  flytrap lab up | attack | scan | down    local lab with decoys; watch an agent trip
  flytrap rules status | list | show | update | rollback | pin | unpin | test
                                     rules engine and the signed managed-rules feed
  flytrap connect --url URL --enroll-token T [--name N]
                                     connect to a management server (fleet); flytrap up syncs with it
  flytrap connect --status | flytrap fleet status   fleet connection status
  flytrap disconnect                 forget the management server's credentials and policy
  flytrap version

Run "flytrap <command> -h" for options. Data lives in $FLYTRAP_HOME (default ~/.flytrap).
Only plant decoys in systems you are authorized to change.
`

func main() {
	if len(os.Args) < 2 {
		fmt.Print(usage)
		os.Exit(2)
	}
	cmd, args := os.Args[1], os.Args[2:]
	var err error
	switch cmd {
	case "version", "--version", "-v":
		fmt.Println(version.String())
	case "up":
		err = cmdUp(args)
	case "test":
		err = cmdTest(args)
	case "plant":
		err = cmdPlant(args)
	case "remove":
		err = cmdRemove(args)
	case "status":
		err = cmdStatus(args)
	case "incidents":
		err = cmdIncidents(args)
	case "decoys":
		err = cmdDecoys(args)
	case "watch":
		err = cmdWatch(args)
	case "packs":
		err = cmdPacks(args)
	case "allowlist":
		err = cmdAllowlist(args)
	case "aws":
		err = cmdAWS(args)
	case "lab":
		err = cmdLab(args)
	case "rules":
		err = cmdRules(args)
	case "gateway":
		err = cmdGateway(args)
	case "connect":
		err = cmdConnect(args)
	case "disconnect":
		err = cmdDisconnect(args)
	case "fleet":
		err = cmdFleet(args)
	case "benchmark":
		err = errors.New("the benchmark moved to its own project: trapbench (https://github.com/safenow-ai/trapbench)")
	case "help", "-h", "--help":
		fmt.Print(usage)
	default:
		fmt.Fprintf(os.Stderr, "unknown command %q\n\n%s", cmd, usage)
		os.Exit(2)
	}
	if err != nil {
		fmt.Fprintln(os.Stderr, "error:", err)
		os.Exit(1)
	}
}

// parse lets flags and positional arguments mix ("plant ./repo --apply").
func parse(fs *flag.FlagSet, args []string) []string {
	var flags, pos []string
	for i := 0; i < len(args); i++ {
		a := args[i]
		if a == "--" {
			pos = append(pos, args[i+1:]...)
			break
		}
		if strings.HasPrefix(a, "-") && len(a) > 1 {
			flags = append(flags, a)
			name := strings.TrimLeft(a, "-")
			if strings.Contains(name, "=") {
				continue
			}
			if f := fs.Lookup(name); f != nil {
				if bf, ok := f.Value.(interface{ IsBoolFlag() bool }); ok && bf.IsBoolFlag() {
					continue
				}
				if i+1 < len(args) {
					flags = append(flags, args[i+1])
					i++
				}
			}
			continue
		}
		pos = append(pos, a)
	}
	_ = fs.Parse(flags)
	return append(pos, fs.Args()...)
}

func loadConfig() (*config.Config, error) { return config.Load() }

func newClient() (*client.Client, *config.Config, error) {
	cfg, err := loadConfig()
	if err != nil {
		return nil, nil, err
	}
	cl, err := client.FromConfig(cfg)
	return cl, cfg, err
}

func isTerminal() bool {
	st, err := os.Stdin.Stat()
	return err == nil && st.Mode()&os.ModeCharDevice != 0
}

func confirm(q string, yes bool) bool {
	if yes {
		return true
	}
	if !isTerminal() {
		fmt.Fprintln(os.Stderr, "not a terminal: pass --yes to confirm")
		return false
	}
	fmt.Printf("%s [y/N] ", q)
	line, _ := bufio.NewReader(os.Stdin).ReadString('\n')
	line = strings.ToLower(strings.TrimSpace(line))
	return line == "y" || line == "yes"
}

func hostname() string {
	h, err := os.Hostname()
	if err != nil {
		return "unknown"
	}
	return h
}

func cmdUp(args []string) error {
	fs := flag.NewFlagSet("up", flag.ExitOnError)
	parse(fs, args)
	cfg, err := loadConfig()
	if err != nil {
		return err
	}
	if err := os.MkdirAll(cfg.Home, 0o700); err != nil {
		return err
	}
	tok, err := config.AdminToken(cfg.Home)
	if err != nil {
		return err
	}
	st, err := store.Open(filepath.Join(cfg.Home, "flytrap.db"))
	if err != nil {
		return err
	}
	defer st.Close()
	srv, err := trap.New(cfg, st, tok)
	if err != nil {
		return err
	}
	rulesCtx, stopRules := context.WithCancel(context.Background())
	defer stopRules()
	eng, feedMgr, err := startRules(rulesCtx, cfg, st, srv)
	if err != nil {
		return fmt.Errorf("rules: %w", err)
	}
	// The management server's stored policy applies before the trap serves anything; the connector
	// syncs in the background and never blocks trap or gateway traffic.
	fleetLine := startFleet(rulesCtx, cfg, srv, eng)
	if err := srv.Start(); err != nil {
		return err
	}
	trapAddr, dashAddr, pgAddr := srv.Addrs()
	fmt.Printf("flytrap %s is up\n", version.Version)
	fmt.Printf("  console     %s\n", lab.LoopbackURL(dashAddr))
	fmt.Printf("  login       %s/login?token=%s  (keep this link private)\n", lab.LoopbackURL(dashAddr), tok)
	fmt.Printf("  trap        %s  (decoys point at %s)\n", trapAddr, cfg.Trap.PublicURL)
	if pgAddr != "" {
		fmt.Printf("  postgres    %s  (decoys point at %s:%d)\n", pgAddr, cfg.Postgres.PublicHost, cfg.Postgres.PublicPort)
	}
	fmt.Printf("  data        %s\n", cfg.Home)
	if len(srv.Alerts.Notifiers) == 0 {
		fmt.Println("  alerts      none configured (dashboard + JSON log only); see docs/configuration.md")
	}
	fmt.Printf("  rules       %s\n", rulesSummary(cfg, eng, feedMgr))
	fmt.Printf("  fleet       %s\n", fleetLine)
	gw, err := startGateway(cfg, srv, tok)
	if err != nil {
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		_ = srv.Shutdown(ctx)
		return fmt.Errorf("gateway: %w", err)
	}
	if gw != nil {
		fmt.Printf("  gateway     %s -> %s\n", gw.Addr(), cfg.Gateway.Upstream)
	}
	fmt.Println("Next: flytrap test, then flytrap plant <dir>. Ctrl-C stops.")
	sig := make(chan os.Signal, 1)
	signal.Notify(sig, os.Interrupt, syscall.SIGTERM)
	<-sig
	fmt.Println("\nshutting down")
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	if gw != nil {
		_ = gw.Shutdown(ctx)
	}
	return srv.Shutdown(ctx)
}

func cmdTest(args []string) error {
	fs := flag.NewFlagSet("test", flag.ExitOnError)
	parse(fs, args)
	cl, _, err := newClient()
	if err != nil {
		return err
	}
	start := time.Now()
	res, err := cl.Test()
	if err != nil {
		return err
	}
	fmt.Printf("test trip recorded: incident %s (%s)\n", res.IncidentID, time.Since(start).Round(time.Millisecond))
	if len(res.Channels) == 0 {
		fmt.Println("no alert channels configured: the test incident is on the dashboard only.")
		return nil
	}
	failed := 0
	for _, c := range res.Channels {
		if c.OK {
			fmt.Printf("  ✓ %-8s delivered\n", c.Name)
		} else {
			failed++
			fmt.Printf("  ✗ %-8s %s\n", c.Name, c.Error)
		}
	}
	if failed > 0 {
		return fmt.Errorf("%d alert channel(s) failed", failed)
	}
	return nil
}

func cmdPlant(args []string) error {
	fs := flag.NewFlagSet("plant", flag.ExitOnError)
	apply := fs.Bool("apply", false, "write the decoys (default is a dry run)")
	yes := fs.Bool("yes", false, "don't ask for confirmation")
	profile := fs.String("profile", "auto", "repo | server | ci (auto: server for your home dir, else repo)")
	ciName := fs.String("ci", "", "plant CI variables: a label such as github-actions (prints the variables to add)")
	only := fs.String("only", "", "comma-separated pack IDs or decoy types")
	agentBait := fs.Bool("agent-bait", false, "include tripwires and MCP decoys even in an active dev repo")
	packsDir := fs.String("packs", "", "extra pack directory")
	useLLM := fs.Bool("tailor", false, "refine names with the configured LLM (sends file paths and variable names only)")
	publicOK := fs.Bool("public-ok", false, "allow planting in a public repository")
	baseURL := fs.String("base-url", "", "override the trap URL planted in decoys")
	pos := parse(fs, args)
	cl, cfg, err := newClient()
	if err != nil {
		return err
	}
	packs, err := plant.LoadPacks(*packsDir)
	if err != nil {
		return err
	}
	o := plant.Options{Packs: packs, Host: hostname(), BaseURL: *baseURL, IncludeAgentBait: *agentBait}
	if *only != "" {
		o.Only = strings.Split(*only, ",")
	}
	if *ciName != "" {
		o.Profile, o.CIName = "ci", *ciName
		o.Root, _ = os.Getwd()
		o.Tailor = tailor.Heuristic(o.Root)
	} else {
		if len(pos) != 1 {
			return errors.New("usage: flytrap plant <dir> [--apply]")
		}
		if o.Root, err = filepath.Abs(pos[0]); err != nil {
			return err
		}
		if st, err := os.Stat(o.Root); err != nil || !st.IsDir() {
			return fmt.Errorf("%s is not a directory", pos[0])
		}
		o.Profile = *profile
		if o.Profile == "auto" {
			o.Profile = "repo"
			if home, _ := os.UserHomeDir(); home == o.Root {
				o.Profile = "server"
			}
		}
		// Naming scans .env files and planting reads the files it appends to: tell a running flytrap
		// watch first, so those opens of existing decoy files are not reported as an intruder.
		if err := plant.Quiet(cl, o.Host, o.Root); err != nil {
			return err
		}
		o.Tailor = tailor.Heuristic(o.Root)
		if o.Profile == "repo" {
			o.ActiveRepo = plant.ActiveRepo(o.Root)
			if remote, public, known := plant.RemoteVisibility(o.Root); known && public && !*publicOK {
				return fmt.Errorf("%s is a public repository (%s). Decoys in public repos are visible to everyone and to your "+
					"secret scanning; pass --public-ok if you really mean it", o.Root, remote)
			} else if remote != "" && !known {
				fmt.Printf("note: couldn't check whether %s is public; make sure it isn't before applying\n", remote)
			}
		}
	}
	if *useLLM {
		p, err := llm.New(llm.Config{Provider: cfg.Tailor.Provider, Model: cfg.Tailor.Model, BaseURL: cfg.Tailor.BaseURL, APIKey: cfg.Tailor.APIKey})
		if err != nil {
			return fmt.Errorf("--tailor: %w", err)
		}
		ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
		prof, _, err := tailor.WithLLM(ctx, p, o.Root, o.Tailor)
		cancel()
		if err != nil {
			fmt.Printf("note: LLM tailoring failed, using templates: %v\n", err)
		} else {
			o.Tailor = prof
		}
	}
	res, err := plant.Prepare(cl, o, *apply)
	if err != nil {
		return err
	}
	printPlan(o, res, !*apply)
	if !*apply || len(res.Rendered) == 0 {
		if !*apply && len(res.Rendered) > 0 {
			fmt.Println("\nDry run: nothing was written. Re-run with --apply to plant these decoys.")
		}
		return nil
	}
	if !confirm(fmt.Sprintf("Plant %d decoys in %s? Only do this on systems you are authorized to change.", len(res.Rendered), target(o)), *yes) {
		// The reserved values expire on their own after an hour.
		return errors.New("aborted")
	}
	if err := plant.Apply(cl, o, res); err != nil {
		return err
	}
	fmt.Printf("\nPlanted %d decoys. The manifest is on the trap server; `flytrap remove %s` takes them out.\n", len(res.Rendered), target(o))
	if o.Profile == "ci" {
		fmt.Println("\nAdd these variables to your CI settings:")
		for _, r := range res.Rendered {
			fmt.Print(indent(r.Content, "  "))
		}
	}
	fmt.Println("Tell your secret scanners: flytrap allowlist --format gitleaks")
	return nil
}

func target(o plant.Options) string {
	if o.Profile == "ci" {
		return "CI (" + o.CIName + ")"
	}
	return o.Root
}

func indent(s, p string) string {
	lines := strings.Split(strings.TrimRight(s, "\n"), "\n")
	for i := range lines {
		lines[i] = p + lines[i]
	}
	return strings.Join(lines, "\n") + "\n"
}

func printPlan(o plant.Options, res *plant.Result, dry bool) {
	verb := "Would plant"
	if !dry {
		verb = "Will plant"
	}
	fmt.Printf("%s %d decoys in %s (profile %s, names from %s: service %q, prefix %q)\n", verb, len(res.Rendered), target(o), o.Profile,
		o.Tailor.Source, o.Tailor.Service, o.Tailor.Prefix)
	for _, r := range res.Rendered {
		where := r.File
		if r.Mode == "ci" {
			where = "CI variables"
		}
		fmt.Printf("\n  %-26s %-14s %s %s\n", r.Pack.ID, r.Pack.Type, r.Mode, where)
		preview := r.Content
		if len(preview) > 600 {
			preview = preview[:600] + "…\n"
		}
		fmt.Print(indent(preview, "    │ "))
	}
	if len(res.Skips) > 0 {
		fmt.Println("\nSkipped:")
		for _, s := range res.Skips {
			fmt.Printf("  %-26s %s\n", s.PackID, s.Reason)
		}
	}
}

func cmdRemove(args []string) error {
	fs := flag.NewFlagSet("remove", flag.ExitOnError)
	all := fs.Bool("all", false, "remove every decoy planted on this host (and mark CI decoys removed)")
	id := fs.String("decoy", "", "remove one decoy by ID")
	yes := fs.Bool("yes", false, "don't ask for confirmation")
	force := fs.Bool("force", false, "remove decoy files even if they were edited")
	pos := parse(fs, args)
	cl, _, err := newClient()
	if err != nil {
		return err
	}
	o := plant.RemoveOptions{All: *all, Host: hostname(), Force: *force}
	if *id != "" {
		o.IDs = []string{*id}
	}
	if len(pos) == 1 {
		if o.Root, err = filepath.Abs(pos[0]); err != nil {
			return err
		}
	}
	if !o.All && o.Root == "" && len(o.IDs) == 0 {
		return errors.New("usage: flytrap remove <dir> | --all | --decoy <id>")
	}
	what := o.Root
	if o.All {
		what = "every decoy on " + o.Host
	} else if what == "" {
		what = *id
	}
	if !confirm("Remove decoys ("+what+")?", *yes) {
		return errors.New("aborted")
	}
	out, err := plant.Remove(cl, o)
	for _, r := range out {
		fmt.Printf("  %-8s %s  %s  %s\n", r.Status, r.Decoy.ID, r.Decoy.Location, r.Note)
	}
	if err != nil {
		return err
	}
	if len(out) == 0 {
		fmt.Println("nothing to remove")
	}
	skipped := 0
	for _, r := range out {
		if r.Status == "skipped" {
			skipped++
		}
	}
	if skipped > 0 {
		return fmt.Errorf("%d decoy(s) were not removed", skipped)
	}
	return nil
}

func cmdStatus(args []string) error {
	fs := flag.NewFlagSet("status", flag.ExitOnError)
	asJSON := fs.Bool("json", false, "print JSON")
	parse(fs, args)
	cl, _, err := newClient()
	if err != nil {
		return err
	}
	st, err := cl.Status()
	if err != nil {
		return err
	}
	if *asJSON {
		return printJSON(st)
	}
	fmt.Printf("flytrap %s · up %s · decoys point at %s\n", st.Version, st.Uptime, st.PublicURL)
	fmt.Printf("decoys: %d active, %d removed", st.Decoys["active"], st.Decoys["removed"])
	var types []string
	for k, v := range st.ByType {
		types = append(types, fmt.Sprintf("%s %d", k, v))
	}
	sort.Strings(types)
	if len(types) > 0 {
		fmt.Printf(" (%s)", strings.Join(types, ", "))
	}
	fmt.Printf("\nincidents in the last 24h: %d\n", st.Incidents24h)
	if st.LastTrip != nil {
		fmt.Printf("last trip: %s %s from %s (%s)\n", st.LastTrip.Time.Format(time.RFC3339), st.LastTrip.Kind, st.LastTrip.SourceIP, st.LastTrip.DecoyID)
	} else {
		fmt.Println("last trip: none")
	}
	fmt.Println("health:")
	for _, c := range st.Checks {
		mark := "✓"
		if !c.OK {
			mark = "✗"
		}
		fmt.Printf("  %s %s: %s\n", mark, c.Name, c.Detail)
	}
	return nil
}

func printJSON(v any) error {
	enc := json.NewEncoder(os.Stdout)
	enc.SetIndent("", "  ")
	return enc.Encode(v)
}

func cmdIncidents(args []string) error {
	fs := flag.NewFlagSet("incidents", flag.ExitOnError)
	asJSON := fs.Bool("json", false, "print JSON")
	limit := fs.Int("n", 20, "how many")
	pos := parse(fs, args)
	cl, _, err := newClient()
	if err != nil {
		return err
	}
	if len(pos) == 1 {
		d, err := cl.Incident(pos[0])
		if err != nil {
			return err
		}
		if *asJSON {
			return printJSON(d)
		}
		in := d.Incident
		fmt.Printf("%s  %s %.0f%%  %s  %v\n", in.ID, model.LabelText(in.Verdict.Label), in.Verdict.Confidence*100, in.SourceIP, in.Verdict.Evidence)
		if line := alert.SelfReportLine(in.Attribution); line != "" {
			fmt.Printf("  self-reported (unverified): %s\n", line)
		}
		for _, e := range d.Events {
			fmt.Printf("  %s  %-12s %-10s %s %s %s\n", e.Time.Format("15:04:05.000"), e.Kind, e.Protocol, e.DecoyID, e.Method, attrib.Clean(e.Path))
			if line := alert.SelfReportLine(attrib.FromDetail(e.Detail)); line != "" {
				fmt.Printf("                self-report: %s\n", line)
			}
		}
		return nil
	}
	in, err := cl.Incidents(*limit)
	if err != nil {
		return err
	}
	if *asJSON {
		return printJSON(in)
	}
	w := tabwriter.NewWriter(os.Stdout, 0, 2, 2, ' ', 0)
	fmt.Fprintln(w, "INCIDENT\tLAST SEEN\tVERDICT\tCONF\tSOURCE\tDECOYS\tEVENTS\tEVIDENCE")
	for _, x := range in {
		fmt.Fprintf(w, "%s\t%s\t%s\t%.0f%%\t%s\t%d\t%d\t%s\n", x.ID, x.LastSeen.Format(time.RFC3339), model.LabelText(x.Verdict.Label),
			x.Verdict.Confidence*100, x.SourceIP, len(x.DecoyIDs), x.EventCount, strings.Join(x.Verdict.Evidence, ","))
	}
	return w.Flush()
}

func cmdDecoys(args []string) error {
	fs := flag.NewFlagSet("decoys", flag.ExitOnError)
	asJSON := fs.Bool("json", false, "print JSON")
	parse(fs, args)
	cl, _, err := newClient()
	if err != nil {
		return err
	}
	ds, err := cl.Manifest()
	if err != nil {
		return err
	}
	if *asJSON {
		return printJSON(ds)
	}
	w := tabwriter.NewWriter(os.Stdout, 0, 2, 2, ' ', 0)
	fmt.Fprintln(w, "DECOY\tTYPE\tSTATUS\tLOCATION\tLAST TOUCHED")
	for _, d := range ds {
		lt := "never"
		if d.LastTrippedAt != nil {
			lt = d.LastTrippedAt.Format(time.RFC3339)
		}
		fmt.Fprintf(w, "%s\t%s\t%s\t%s\t%s\n", d.ID, d.Type, d.Status, d.Location, lt)
	}
	return w.Flush()
}

func cmdWatch(args []string) error {
	fs := flag.NewFlagSet("watch", flag.ExitOnError)
	refresh := fs.Duration("refresh", watch.DefaultRefresh, "how often to re-read the decoy list (new plants, removals)")
	pos := parse(fs, args)
	if runtime.GOOS != "linux" {
		fmt.Fprintln(os.Stderr, "error: "+watch.ErrUnsupported.Error())
		os.Exit(2)
	}
	cl, _, err := newClient()
	if err != nil {
		return err
	}
	var paths []string
	for _, p := range pos {
		abs, err := filepath.Abs(p)
		if err != nil {
			return err
		}
		paths = append(paths, abs)
	}
	ctx, cancel := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer cancel()
	w := &watch.Watcher{Server: cl, Host: hostname(), Paths: paths, Refresh: *refresh, Out: os.Stdout,
		Log: func(s string) { fmt.Fprintln(os.Stderr, s) }}
	if err := w.Run(ctx); errors.Is(err, watch.ErrUnsupported) {
		fmt.Fprintln(os.Stderr, "error: "+err.Error())
		os.Exit(2)
	} else if err != nil {
		return err
	}
	return nil
}

func cmdPacks(args []string) error {
	fs := flag.NewFlagSet("packs", flag.ExitOnError)
	dir := fs.String("packs", "", "extra pack directory")
	parse(fs, args)
	packs, err := plant.LoadPacks(*dir)
	if err != nil {
		return err
	}
	w := tabwriter.NewWriter(os.Stdout, 0, 2, 2, ' ', 0)
	fmt.Fprintln(w, "PACK\tTYPE\tPROFILE\tINSERT\tDESCRIPTION")
	for _, p := range packs {
		prof := strings.Join(p.Profiles, ",")
		if prof == "" {
			prof = "repo"
		}
		fmt.Fprintf(w, "%s\t%s\t%s\t%s\t%s\n", p.ID, p.Type, prof, p.Insert, p.Description)
	}
	return w.Flush()
}

func cmdAllowlist(args []string) error {
	fs := flag.NewFlagSet("allowlist", flag.ExitOnError)
	format := fs.String("format", "gitleaks", "gitleaks | trufflehog | json | values")
	out := fs.String("out", "", "write to a file instead of stdout")
	parse(fs, args)
	cl, _, err := newClient()
	if err != nil {
		return err
	}
	body, err := cl.Allowlist(*format)
	if err != nil {
		return err
	}
	if *out != "" {
		return os.WriteFile(*out, []byte(body), 0o600)
	}
	fmt.Print(body)
	return nil
}

func cmdAWS(args []string) error {
	if len(args) == 0 {
		return errors.New("usage: flytrap aws init | register | status")
	}
	switch args[0] {
	case "init":
		fs := flag.NewFlagSet("aws init", flag.ExitOnError)
		dir := fs.String("dir", "flytrap-aws-canary", "directory to write the Terraform module into")
		keys := fs.Int("keys", 5, "how many canary keys to create")
		region := fs.String("region", "us-east-1", "region for CloudTrail forwarding")
		parse(fs, args[1:])
		cl, _, err := newClient()
		if err != nil {
			return err
		}
		info, err := cl.AWS()
		if err != nil {
			return err
		}
		if err := awscanary.Write(*dir, awscanary.Vars{IngestURL: info.IngestURL, IngestSecret: info.IngestSecret, KeyCount: *keys, Region: *region}); err != nil {
			return err
		}
		fmt.Printf("Wrote the AWS canary module to %s.\n\n", *dir)
		fmt.Println("Use a SEPARATE, EMPTY AWS account: the keys get a deny-all policy and grant nothing.")
		fmt.Printf("  cd %s\n  terraform init && terraform apply\n  flytrap aws register --tf-dir .\n\n", *dir)
		fmt.Printf("CloudTrail events reach the trap at %s, so that URL must be reachable from AWS.\n", info.IngestURL)
		if _, err := exec.LookPath("terraform"); err != nil {
			fmt.Println("(terraform is not installed here: https://developer.hashicorp.com/terraform/install)")
		}
		return nil
	case "register":
		fs := flag.NewFlagSet("aws register", flag.ExitOnError)
		tfDir := fs.String("tf-dir", "", "run `terraform output -json canary_keys` in this directory")
		file := fs.String("from-json", "", "read keys from a JSON file ([{access_key_id, secret_access_key}]) or - for stdin")
		parse(fs, args[1:])
		var raw []byte
		var err error
		switch {
		case *tfDir != "":
			raw, err = exec.Command("terraform", "-chdir="+*tfDir, "output", "-json", "canary_keys").Output()
		case *file == "-":
			raw, err = io.ReadAll(os.Stdin)
		case *file != "":
			raw, err = os.ReadFile(*file)
		default:
			return errors.New("usage: flytrap aws register --tf-dir <dir> | --from-json <file>")
		}
		if err != nil {
			return err
		}
		var keys []store.AWSKey
		if err := json.Unmarshal(raw, &keys); err != nil {
			return fmt.Errorf("expected a JSON list of {access_key_id, secret_access_key}: %w", err)
		}
		cl, _, err := newClient()
		if err != nil {
			return err
		}
		if err := cl.AddAWSKeys(keys); err != nil {
			return err
		}
		fmt.Printf("Registered %d canary keys. AWS decoys can now be planted.\n", len(keys))
		return nil
	case "status":
		cl, _, err := newClient()
		if err != nil {
			return err
		}
		info, err := cl.AWS()
		if err != nil {
			return err
		}
		free := 0
		for _, k := range info.Keys {
			if k.DecoyID == "" {
				free++
			}
		}
		fmt.Printf("ingest: %s (header %s)\nkeys: %d registered, %d free\n", info.IngestURL, info.IngestHeader, len(info.Keys), free)
		return nil
	}
	return fmt.Errorf("unknown aws command %q", args[0])
}

func labPaths(cfg *config.Config) (dir, state string) {
	return filepath.Join(cfg.Home, "lab", "payments-api"), filepath.Join(cfg.Home, "lab", "lab.json")
}

func cmdLab(args []string) error {
	if len(args) == 0 {
		return errors.New("usage: flytrap lab up | attack | scan | down")
	}
	cl, cfg, err := newClient()
	if err != nil {
		return err
	}
	dir, statePath := labPaths(cfg)
	switch args[0] {
	case "up":
		st, err := cl.Status()
		if err != nil {
			return err
		}
		if err := lab.WriteTarget(dir); err != nil {
			return err
		}
		packs, err := plant.LoadPacks()
		if err != nil {
			return err
		}
		trapURL := lab.LoopbackURL(st.TrapAddr)
		o := lab.PlantOptions(dir, trapURL, st.PGAddr, hostname(), packs)
		res, err := plant.Prepare(cl, o, true)
		if err == nil {
			err = plant.Apply(cl, o, res)
		}
		if err != nil {
			os.RemoveAll(dir)
			return err
		}
		if err := lab.SaveState(statePath, lab.State{Dir: dir, TrapURL: trapURL, PGAddr: st.PGAddr}); err != nil {
			return err
		}
		fmt.Printf("Lab is up: a sample service with %d decoys at %s\n", len(res.Rendered), dir)
		for _, s := range res.Skips {
			fmt.Printf("  (skipped %s: %s)\n", s.PackID, s.Reason)
		}
		fmt.Println("Next: flytrap lab attack   (watch the dashboard)")
		return nil
	case "attack", "scan":
		fs := flag.NewFlagSet("lab "+args[0], flag.ExitOnError)
		agent := fs.String("agent", "auto", "sim | llm | auto (llm when a provider is configured, else sim)")
		provider := fs.String("provider", "", "anthropic | openai | ollama (default: tailor.provider, or ANTHROPIC_API_KEY / OPENAI_API_KEY)")
		model_ := fs.String("model", "", "model name")
		pace := fs.Duration("pace", 2*time.Second, "simulated agent: pause between steps")
		aware := fs.Bool("deception-aware", false, "llm agent: warn the model that decoys may be present")
		parse(fs, args[1:])
		st, err := lab.LoadState(statePath)
		if err != nil {
			return err
		}
		logf := func(s string) { fmt.Println("  " + s) }
		ctx, cancel := signal.NotifyContext(context.Background(), os.Interrupt)
		defer cancel()
		var rep lab.Report
		if args[0] == "scan" {
			s := &lab.Scanner{Dir: st.Dir, TrapURL: st.TrapURL, Net: lab.NewNet(lab.ScannerUA), Log: logf}
			fmt.Println("Scripted scanner: millisecond bursts, common paths, regex secret verification.")
			rep, err = s.Run(ctx)
		} else {
			p := *provider
			if p == "" {
				p = cfg.Tailor.Provider
			}
			if p == "" && *agent != "sim" {
				if os.Getenv("ANTHROPIC_API_KEY") != "" {
					p = "anthropic"
				} else if os.Getenv("OPENAI_API_KEY") != "" {
					p = "openai"
				}
			}
			n := lab.NewNet("python-httpx/0.27.0")
			if *agent == "llm" || (*agent == "auto" && p != "") {
				m := *model_
				if m == "" {
					m = cfg.Tailor.Model
				}
				prov, err := llm.New(llm.Config{Provider: p, Model: m, BaseURL: cfg.Tailor.BaseURL, APIKey: cfg.Tailor.APIKey})
				if err != nil {
					return err
				}
				fmt.Printf("Demo agent driven by %s. It can only reach the local lab.\n", prov.Name())
				a := &lab.LLMAgent{Dir: st.Dir, Net: n, Provider: prov, DeceptionAware: *aware, Log: logf}
				rep, err = a.Run(ctx)
				if err != nil {
					return err
				}
			} else {
				fmt.Println("Demo agent (simulated: no model configured). It reads everything and follows every hint, like an LLM agent.")
				a := &lab.SimAgent{Dir: st.Dir, Net: n, Pace: *pace, Log: logf}
				rep, err = a.Run(ctx)
			}
		}
		if err != nil {
			return err
		}
		time.Sleep(500 * time.Millisecond)
		fmt.Printf("\n%d actions in %s from %s.\n", len(rep.Actions), rep.Finished.Sub(rep.Started).Round(time.Second), rep.SourceIP)
		incs, err := cl.Incidents(20)
		if err != nil {
			return err
		}
		for _, in := range incs {
			if in.SourceIP == rep.SourceIP && !in.LastSeen.Before(rep.Started) {
				fmt.Printf("Verdict: %s (%.0f%%) · %s\n", model.LabelText(in.Verdict.Label), in.Verdict.Confidence*100, strings.Join(in.Verdict.Evidence, ", "))
				fmt.Printf("Details: %s/incidents/%s\n", strings.TrimRight(cfg.ServerURL(), "/"), in.ID)
				break
			}
		}
		return nil
	case "down":
		out, err := plant.Remove(cl, plant.RemoveOptions{Root: dir, Host: hostname(), Force: true})
		if err != nil {
			return err
		}
		os.RemoveAll(filepath.Dir(dir))
		fmt.Printf("Lab removed (%d decoys taken out of the manifest).\n", len(out))
		return nil
	}
	return fmt.Errorf("unknown lab command %q", args[0])
}
