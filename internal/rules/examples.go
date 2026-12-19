package rules

import (
	"fmt"
	"strings"
)

// SecretPaths are well-known locations of credentials and secret configuration, as path_in
// patterns. The gateway counts requests for them into session.secret_path_hits_1m.
var SecretPaths = []string{
	"*/.env", "*/.env.*", "*/.envrc", "*/.git/config", "*/.git-credentials", "*/.gitconfig",
	"*/.aws/credentials", "*/.aws/config", "*/.boto", "*/.s3cfg", "*/.azure/credentials", "*/.config/gcloud/*",
	"*/credentials.json", "*/service-account.json", "*/serviceaccount.json", "*/secrets.json", "*/secrets.yml",
	"*/secrets.yaml", "*/.ssh/id_rsa", "*/.ssh/id_ed25519", "*/.ssh/id_ecdsa", "*/id_rsa", "*/id_ed25519",
	"*/.npmrc", "*/.pypirc", "*/.netrc", "*/.pgpass", "*/.my.cnf", "*/.docker/config.json", "*/.kube/config",
	"*/kubeconfig", "*/.vault-token", "*/.htpasswd", "*/wp-config.php", "*/wp-config.php.bak", "*/wp-config.php~",
	"*/config/database.yml", "*/config/secrets.yml", "*/config/master.key", "*/config/credentials.yml.enc",
	"*/terraform.tfstate", "*/terraform.tfstate.backup", "*/terraform.tfvars", "*/.terraform/*",
	"*/application.properties", "*/application.yml", "*/application-prod.yml", "*/appsettings.json",
	"*/appsettings.production.json", "*/settings.py", "*/local_settings.py", "*/.mcp.json", "*/mcp.json",
	"*/.cursor/mcp.json", "*/claude_desktop_config.json", "*/.claude/settings.json", "*/.claude.json",
}

// IsSecretPath reports whether a request path is a well-known secret location (SecretPaths).
func IsSecretPath(path string) bool {
	p := strings.ToLower(path)
	if i := strings.IndexAny(p, "?#"); i >= 0 {
		p = p[:i]
	}
	for _, pat := range SecretPaths {
		if PathMatch(p, pat) {
			return true
		}
	}
	return false
}

// ExampleResult is the outcome of one rule example.
type ExampleResult struct {
	Rule string `json:"rule"`
	Name string `json:"name"`
	Want bool   `json:"want"`
	Got  bool   `json:"got"`
	Err  string `json:"error,omitempty"`
}

// OK reports whether the example passed.
func (r ExampleResult) OK() bool { return r.Err == "" && r.Want == r.Got }

// RunExamples compiles a rule and runs its tests. An evaluation error fails the example (in
// production it would fail open, which a test should notice).
func RunExamples(r *Rule) ([]ExampleResult, error) {
	prg, err := Compile(r.Expression)
	if err != nil {
		return nil, fmt.Errorf("%s: %w", r.ID, err)
	}
	var out []ExampleResult
	for _, t := range r.Tests {
		req, sess, d := t.Request, t.Session, t.Decoy
		if req.Headers != nil {
			lower := make(map[string]string, len(req.Headers))
			for k, v := range req.Headers {
				lower[strings.ToLower(k)] = v
			}
			req.Headers = lower
		}
		res := ExampleResult{Rule: r.ID, Name: t.Name, Want: t.Match}
		v, _, err := prg.tracked.Eval(&activation{r: &req, s: &sess, d: &d})
		if err != nil {
			res.Err = err.Error()
		} else {
			res.Got = v.Value() == true
		}
		out = append(out, res)
	}
	return out, nil
}
