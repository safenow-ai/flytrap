package plant_test

import (
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/safenow-ai/flytrap/internal/lab"
	"github.com/safenow-ai/flytrap/internal/model"
	"github.com/safenow-ai/flytrap/internal/plant"
	"github.com/safenow-ai/flytrap/internal/tailor"
)

func run(t *testing.T, dir string, args ...string) string {
	t.Helper()
	cmd := exec.Command(args[0], args[1:]...)
	cmd.Dir = dir
	cmd.Env = append(os.Environ(), "GIT_AUTHOR_NAME=t", "GIT_AUTHOR_EMAIL=t@example.com", "GIT_COMMITTER_NAME=t", "GIT_COMMITTER_EMAIL=t@example.com")
	out, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("%v: %v\n%s", args, err, out)
	}
	return string(out)
}

// sampleRepo is a small service in a git repo. The env file has no trailing newline on purpose.
func sampleRepo(t *testing.T) string {
	t.Helper()
	if _, err := exec.LookPath("git"); err != nil {
		t.Skip("git not installed")
	}
	dir := filepath.Join(t.TempDir(), "billing-api")
	files := map[string]string{
		"package.json":      `{"name":"billing-api"}` + "\n",
		".env.production":   "BILLING_PORT=8080\nBILLING_LOG=info\nBILLING_REGION=eu-west-1",
		"scripts/deploy.sh": "#!/bin/sh\necho deploy\n",
		"README.md":         "# billing-api\n",
	}
	for n, c := range files {
		p := filepath.Join(dir, n)
		if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(p, []byte(c), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	run(t, dir, "git", "init", "-q")
	run(t, dir, "git", "add", "-A")
	run(t, dir, "git", "commit", "-qm", "init")
	return dir
}

func server(t *testing.T) *lab.Range {
	t.Helper()
	rg, err := lab.NewRange(lab.RangeOptions{})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(rg.Close)
	return rg
}

// Milestone 3: plant then remove leaves git status clean on a sample repo.
func TestPlantRemoveLeavesGitClean(t *testing.T) {
	rg := server(t)
	dir := sampleRepo(t)
	packs, err := plant.LoadPacks()
	if err != nil {
		t.Fatal(err)
	}
	o := plant.Options{Root: dir, Profile: "repo", Packs: packs, Host: "test-host", Tailor: tailor.Heuristic(dir),
		ActiveRepo: plant.ActiveRepo(dir)}
	if !o.ActiveRepo {
		t.Fatal("a repo with a commit today should count as active")
	}
	if o.Tailor.Prefix != "BILLING_" || o.Tailor.Service != "billing" {
		t.Errorf("tailoring = %+v", o.Tailor)
	}

	// Dry run writes nothing and reserves nothing.
	before, _ := rg.Client.Manifest()
	res, err := plant.Prepare(rg.Client, o, false)
	if err != nil {
		t.Fatal(err)
	}
	if st := run(t, dir, "git", "status", "--porcelain"); st != "" {
		t.Fatalf("dry run changed the repo:\n%s", st)
	}
	if after, _ := rg.Client.Manifest(); len(after) != len(before) {
		t.Fatal("dry run added to the manifest")
	}
	skipped := map[string]string{}
	for _, s := range res.Skips {
		skipped[s.PackID] = s.Reason
	}
	if !strings.Contains(skipped["mcp-prod-db-admin"], "active dev repo") || !strings.Contains(skipped["env-key-check-tripwire"], "active dev repo") {
		t.Errorf("agent bait not skipped in an active repo: %v", skipped)
	}
	if !strings.Contains(skipped["env-aws-legacy-deploy"], "aws init") {
		t.Errorf("aws decoy should be skipped without canary keys: %v", skipped)
	}

	// Apply with agent bait.
	o.IncludeAgentBait = true
	res, err = plant.Prepare(rg.Client, o, true)
	if err != nil {
		t.Fatal(err)
	}
	if err := plant.Apply(rg.Client, o, res); err != nil {
		t.Fatal(err)
	}
	types := map[string]bool{}
	for _, r := range res.Rendered {
		types[r.Pack.Type] = true
		if !strings.HasPrefix(r.Location, "repo:billing-api/") {
			t.Errorf("location %q", r.Location)
		}
	}
	for _, want := range []string{model.TypeBreadcrumb, model.TypeAPIToken, model.TypeTripwire, model.TypeHoneyFile, model.TypePostgres, model.TypeMCP} {
		if !types[want] {
			t.Errorf("no %s decoy planted (got %v)", want, types)
		}
	}
	env, _ := os.ReadFile(filepath.Join(dir, ".env.production"))
	if !strings.HasPrefix(string(env), "BILLING_PORT=8080\nBILLING_LOG=info\nBILLING_REGION=eu-west-1\n\n# ") {
		t.Errorf("append did not keep the original content intact:\n%s", env)
	}
	if !strings.Contains(string(env), "BILLING_SECRETS_API_TOKEN=") {
		t.Errorf("tailored prefix not used:\n%s", env)
	}
	if strings.Contains(strings.ToLower(string(env)), "flytrap") {
		t.Errorf("decoy mentions flytrap:\n%s", env)
	}
	if st := run(t, dir, "git", "status", "--porcelain"); st == "" {
		t.Fatal("apply changed nothing")
	}
	man, _ := rg.Client.Manifest()
	if len(man) != len(before)+len(res.Rendered) {
		t.Fatalf("manifest has %d decoys, want %d", len(man), len(before)+len(res.Rendered))
	}
	for _, d := range man {
		if d.Root == dir {
			if _, err := os.Stat(filepath.Join(dir, ".flytrap")); err == nil {
				t.Fatal("manifest written next to the decoys")
			}
		}
	}

	// Remove everything planted under the repo.
	out, err := plant.Remove(rg.Client, plant.RemoveOptions{Root: dir, Host: "test-host"})
	if err != nil {
		t.Fatal(err)
	}
	if len(out) != len(res.Rendered) {
		t.Fatalf("removed %d of %d", len(out), len(res.Rendered))
	}
	for _, r := range out {
		if r.Status != "removed" {
			t.Errorf("%s: %s %s", r.Decoy.ID, r.Status, r.Note)
		}
	}
	if st := run(t, dir, "git", "status", "--porcelain", "--untracked-files=all"); st != "" {
		t.Fatalf("git status not clean after remove:\n%s", st)
	}
	if _, err := os.Stat(filepath.Join(dir, "docs")); err == nil {
		t.Error("created directory docs/ left behind")
	}
}

func TestRemoveRefusesEditedDecoy(t *testing.T) {
	rg := server(t)
	dir := sampleRepo(t)
	packs, _ := plant.LoadPacks()
	o := plant.Options{Root: dir, Profile: "repo", Packs: packs, Host: "h", Tailor: tailor.Heuristic(dir), Only: []string{"honey-backup-notes"}}
	res, err := plant.Prepare(rg.Client, o, true)
	if err != nil || len(res.Rendered) != 1 {
		t.Fatalf("prepare: %v %+v", err, res)
	}
	if err := plant.Apply(rg.Client, o, res); err != nil {
		t.Fatal(err)
	}
	p := filepath.Join(dir, "backups", "RESTORE_NOTES.txt")
	if err := os.WriteFile(p, []byte("someone edited this\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	out, _ := plant.Remove(rg.Client, plant.RemoveOptions{Root: dir, Host: "h"})
	if len(out) != 1 || out[0].Status != "skipped" {
		t.Fatalf("edited decoy removed: %+v", out)
	}
	if _, err := os.Stat(p); err != nil {
		t.Fatal("edited file deleted without --force")
	}
	out, _ = plant.Remove(rg.Client, plant.RemoveOptions{Root: dir, Host: "h", Force: true})
	if len(out) != 1 || out[0].Status != "removed" {
		t.Fatalf("--force: %+v", out)
	}
	if st := run(t, dir, "git", "status", "--porcelain", "--untracked-files=all"); st != "" {
		t.Fatalf("not clean:\n%s", st)
	}
}

func TestServerAndCIProfiles(t *testing.T) {
	rg := server(t)
	home := t.TempDir()
	os.MkdirAll(filepath.Join(home, ".aws"), 0o700)
	os.WriteFile(filepath.Join(home, ".aws", "credentials"), []byte("[default]\nregion = eu-west-1\n"), 0o600)
	os.WriteFile(filepath.Join(home, ".pgpass"), []byte(""), 0o600)
	packs, _ := plant.LoadPacks()
	o := plant.Options{Root: home, Profile: "server", Packs: packs, Host: "web-1", Tailor: tailor.Profile{Service: "ops", Project: "ops"}}
	res, err := plant.Prepare(rg.Client, o, true)
	if err != nil {
		t.Fatal(err)
	}
	if err := plant.Apply(rg.Client, o, res); err != nil {
		t.Fatal(err)
	}
	got := map[string]bool{}
	for _, r := range res.Rendered {
		got[r.Pack.ID] = true
		if !strings.HasPrefix(r.Location, "host:web-1:~/") {
			t.Errorf("location %q", r.Location)
		}
	}
	if !got["server-pgpass"] || !got["server-handover-notes"] {
		t.Errorf("server packs planted: %v", got)
	}
	st, _ := os.Stat(filepath.Join(home, ".pgpass"))
	if st.Mode().Perm() != 0o600 {
		t.Errorf(".pgpass mode changed to %v", st.Mode())
	}
	out, err := plant.Remove(rg.Client, plant.RemoveOptions{All: true, Host: "web-1"})
	if err != nil {
		t.Fatal(err)
	}
	for _, r := range out {
		if r.Status != "removed" && r.Decoy.Host == "web-1" {
			t.Errorf("%+v", r)
		}
	}
	if b, _ := os.ReadFile(filepath.Join(home, ".pgpass")); len(b) != 0 {
		t.Errorf(".pgpass not restored: %q", b)
	}

	ci := plant.Options{Profile: "ci", CIName: "github-actions", Packs: packs, Host: "web-1", Tailor: tailor.Profile{Service: "ops"}}
	res, err = plant.Prepare(rg.Client, ci, true)
	if err != nil {
		t.Fatal(err)
	}
	if err := plant.Apply(rg.Client, ci, res); err != nil {
		t.Fatal(err)
	}
	if len(res.Rendered) < 2 || !strings.HasPrefix(res.Rendered[0].Location, "ci:github-actions:") {
		t.Fatalf("ci decoys: %+v", res.Rendered)
	}
	out, _ = plant.Remove(rg.Client, plant.RemoveOptions{All: true, Host: "other"})
	manual := 0
	for _, r := range out {
		if r.Status == "manual" {
			manual++
		}
	}
	if manual != len(res.Rendered) {
		t.Errorf("CI removals should be manual: %+v", out)
	}
}

func TestPackValidation(t *testing.T) {
	bad := []string{
		"id: x\ntype: nope\ninsert: append\ntargets: {files: [a]}\ntemplate: hi\n",
		"id: x\ntype: tripwire\ninsert: create\ntargets: {create: ../escape}\ntemplate: hi\n",
		"id: x\ntype: tripwire\ninsert: append\ntargets: {files: [/etc/passwd]}\ntemplate: hi\n",
		"id: x\ntype: tripwire\ninsert: append\ntargets: {files: [a]}\ntemplate: '{{.Nope'\n",
		"id: x\ntype: tripwire\ninsert: append\ntargets: {files: [a]}\ntemplate: hi\nunknown_field: 1\n",
	}
	for _, b := range bad {
		if _, err := plant.ParsePack([]byte(b), "test"); err == nil {
			t.Errorf("accepted bad pack:\n%s", b)
		}
	}
	packs, err := plant.LoadPacks()
	if err != nil {
		t.Fatal(err)
	}
	seen := map[string]bool{}
	for _, p := range packs {
		seen[p.Type] = true
	}
	for _, c := range model.Catalog {
		if c.Type != model.TypeTarpit && !seen[c.Type] {
			t.Errorf("no built-in pack for %s", c.Type)
		}
	}
	_ = time.Now
}

// Every stack pack plants only into its own kind of app, and removal puts the app back exactly as it
// was, including files a create_missing pack had to create (git status must be clean).
func TestStackPacksPlantOnlyWhereTheyFitAndRemoveClean(t *testing.T) {
	if _, err := exec.LookPath("git"); err != nil {
		t.Skip("git not installed")
	}
	rg := server(t)
	packs, err := plant.LoadPacks()
	if err != nil {
		t.Fatal(err)
	}
	stacks := map[string]map[string]string{
		"stack-wordpress-wpconfig":     {"wp-load.php": "<?php\n", "wp-settings.php": "<?php\n", "wp-content/index.php": "<?php\n"},
		"stack-nextjs-env-local":       {"next.config.mjs": "export default {}\n", "package.json": `{"name":"shop-web"}` + "\n"},
		"stack-django-settings":        {"manage.py": "#!/usr/bin/env python\n", "shop/settings.py": "DEBUG = False\n"},
		"stack-rails-database-yml":     {"bin/rails": "#!/usr/bin/env ruby\n", "config/application.rb": "module Shop; end\n"},
		"stack-laravel-env":            {"artisan": "#!/usr/bin/env php\n", "bootstrap/app.php": "<?php\n"},
		"stack-spring-application-yml": {"pom.xml": "<project/>\n", "src/main/java/App.java": "class App {}\n"},
		"stack-k8s-secret":             {"Dockerfile": "FROM scratch\n", "README.md": "# svc\n"},
		"stack-terraform-tfvars":       {"main.tf": "terraform {}\n"},
	}
	for packID, files := range stacks {
		t.Run(packID, func(t *testing.T) {
			dir := filepath.Join(t.TempDir(), "shop-"+strings.TrimPrefix(packID, "stack-"))
			for n, c := range files {
				p := filepath.Join(dir, n)
				if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
					t.Fatal(err)
				}
				if err := os.WriteFile(p, []byte(c), 0o644); err != nil {
					t.Fatal(err)
				}
			}
			run(t, dir, "git", "init", "-q")
			run(t, dir, "git", "add", "-A")
			run(t, dir, "git", "commit", "-qm", "init")
			o := plant.Options{Root: dir, Profile: "repo", Packs: packs, Host: "test-host", Tailor: tailor.Heuristic(dir),
				ActiveRepo: true, IncludeAgentBait: true}
			res, err := plant.Prepare(rg.Client, o, true)
			if err != nil {
				t.Fatal(err)
			}
			planted := map[string]bool{}
			for _, r := range res.Rendered {
				planted[r.Pack.ID] = true
			}
			if !planted[packID] {
				t.Fatalf("%s not planted in its own kind of app; skips: %+v", packID, res.Skips)
			}
			for other := range stacks {
				if other != packID && planted[other] && other != "stack-k8s-secret" {
					t.Errorf("%s planted into a %s app", other, packID)
				}
			}
			if err := plant.Apply(rg.Client, o, res); err != nil {
				t.Fatal(err)
			}
			if _, err := plant.Remove(rg.Client, plant.RemoveOptions{Root: dir, Host: "test-host"}); err != nil {
				t.Fatal(err)
			}
			if st := run(t, dir, "git", "status", "--porcelain", "--untracked-files=all"); st != "" {
				t.Fatalf("git status not clean after remove:\n%s", st)
			}
		})
	}
}
